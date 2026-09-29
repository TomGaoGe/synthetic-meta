"""The STAN synthesizer: one autoregressive network per column.

Vendored and trimmed from ShengzheXu/stan (``stannetflow/synthesizers/stan.py``).

Columns are generated in ``execute_order`` within each row. Every model sees the
same ``(dim_window + 1, dim_in)`` context rectangle — ``dim_window`` previous
flows plus the current one — with a progressive mask that hides the columns not
yet predicted. That is what lets column 6 condition on column 5 of the same flow.

Local changes versus upstream:

* ``sample`` now routes every draw through ``_fill_variable_i``, exactly as
  ``time_series_sample`` always did. Upstream wrote the raw softmax class index
  straight into the context, which meant generated ports, protocol and
  direction were all decoded wrong (and UDP could never be produced at all).
* Checkpoints and the loss log go to an explicit ``run_dir`` instead of
  ``./saved_model`` relative to the working directory.
* ``sample`` derives hour-of-day from the accumulated gaps instead of drawing
  it, as ``time_series_sample`` did. Both now share one row loop. Time is in
  the vector twice — hour and inter-arrival gap — and ``decode`` rebuilds the
  timestamp from the gaps, so a drawn hour contradicted the flow's own
  timestamp (15.9% agreement, correlation -0.47 on a trained run).
* Gradient-norm clipping in ``batch_fit``.
* ``bin_loss`` carries a penalty on mixture mass outside [0, 1] — see
  ``nets.MixtureDensityNetwork.out_of_support_mass``. Upstream's likelihood is
  evaluated only at observed targets, so stray mass was free.
* Out-of-range continuous draws are clamped rather than zeroed after retries.
* ``STANCustomDataset`` reads with ``header=None`` — the CSV has no header, and
  inferring one silently ate the first flow.

Dropped from upstream: ``fit`` (whole-batch path, unused), ``validate_loss``,
``NetflowFormatTransformer`` (see ``stanlab.encoding``) and
``STANTemporalTransformer`` (see ``stanlab.windowing``).
"""

import csv
import logging
import os
import sys
import time
from collections import OrderedDict
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.optim as optim
from torch.utils.data.dataset import Dataset

from stanlab.model.nets import SingleTaskNet, device

logger = logging.getLogger(__name__)

ARCH = {
    # arch_mode -> (encoder_arch, gmm_arch, gmm_lr, dec_arch, dec_lr)
    "A": (None, ["gmm", 2], 0.02, ["softmax", 100], 0.02),
    "B": ([64, 64, "M", 128, 128, "M"], ["gmm", 10], 0.001, ["softmax", 100], 0.01),
}


class STANSynthesizer:
    def __init__(self, dim_in, dim_window, discrete_columns=(), categorical_columns=None,
                 execute_order=None, learning_mode="B", arch_mode="A", run_dir=None,
                 lr_continuous=None, lr_discrete=None, grad_clip=0.0, support_penalty=0.0,
                 derived_columns=()):
        assert learning_mode in ("A", "B"), "Unknown mask type"
        assert arch_mode in ARCH, f"Unknown arch mode {arch_mode!r}"

        self.dim_in = dim_in
        self.dim_window = dim_window
        self.execute_order = list(execute_order) if execute_order else None
        self.grad_clip = grad_clip
        self.run_dir = Path(run_dir) if run_dir else None
        self.cur_epoch = 0

        # ── Column bookkeeping ────────────────────────────────────────────────
        # A "discrete" column group is a one-hot block ([11,12] = direction);
        # a "categorical" column is a single value holding a class id.
        self.discrete_columns = [list(g) for g in discrete_columns]
        self.categorical_columns_dim = dict(categorical_columns or {})
        self.discrete_belong = {}
        for group in self.discrete_columns:
            for col in group:
                self.discrete_belong[col] = group[0]
                self.categorical_columns_dim[group[0]] = self.categorical_columns_dim.get(group[0], 0) + 1

        self.cont_agents, self.disc_agents = [], []
        for col in range(self.dim_in):
            if col in self.discrete_belong:
                head = self.discrete_belong[col]
                if head not in self.disc_agents:
                    self.disc_agents.append(head)
            elif col in self.categorical_columns_dim:
                self.disc_agents.append(col)
            else:
                self.cont_agents.append(col)

        if self.execute_order is None:
            self.execute_order = self.cont_agents + self.disc_agents

        # ── Model construction ────────────────────────────────────────────────
        encoder_arch, gmm_arch, gmm_lr, dec_arch, dec_lr = ARCH[arch_mode]
        if lr_continuous is not None:
            gmm_lr = lr_continuous
        if lr_discrete is not None:
            dec_lr = lr_discrete

        self.models, self.optimizers, self.schedulers = {}, {}, {}
        # Derived columns (attack memory) are never predicted: they are known
        # before a row is generated, so every head sees them from the start.
        self.derived_columns = list(derived_columns)
        p_mask = [0] * dim_in
        for col in self.derived_columns:
            p_mask[col] = 1
        for col in self.execute_order:
            mask_mode = None if learning_mode == "A" else list(p_mask)
            if col in self.cont_agents:
                dim_out, decoder_arch, lr = 1, gmm_arch, gmm_lr
            elif col in self.disc_agents:
                dim_out, decoder_arch, lr = self.categorical_columns_dim[col], dec_arch, dec_lr
            else:
                raise ValueError(f"Column {col} in execute_order is neither continuous nor discrete.")

            model = SingleTaskNet(dim_in=dim_in, dim_out=dim_out, dim_window=dim_window,
                                  mask_mode=mask_mode, encoder_arch=encoder_arch,
                                  decoder_arch=decoder_arch, model_tag=col,
                                  support_penalty=support_penalty)
            self.models[col] = model.to(device)
            self.optimizers[col] = optim.Adam(model.parameters(), lr=lr)
            self.schedulers[col] = optim.lr_scheduler.StepLR(self.optimizers[col], step_size=10, gamma=0.9)

            # Reveal this column to every model built after it.
            if col in self.discrete_belong:
                for j in range(col, col + self.categorical_columns_dim[col]):
                    p_mask[j] = 1
            else:
                p_mask[col] = 1

    # ── Column access ─────────────────────────────────────────────────────────

    def _get_variable_i(self, y, col_i):
        """Slice the target for one column: a one-hot block, or a single value."""
        if col_i in self.discrete_belong:
            width = self.categorical_columns_dim[col_i]
            return y[:, col_i : col_i + width]
        return y[:, col_i].view(-1, 1)

    def _fill_variable_i(self, y, col_i, fill):
        """Write a sampled value back into the context in *encoded* form.

        One-hot groups get a real one-hot; categorical columns get
        ``class / n_classes`` so they land in [0, 1) like every other feature.
        This is what keeps the generated context distributed like the training
        context — and what the decoder expects to read back.
        """
        if col_i in self.discrete_belong:
            y[-1, col_i + int(fill)] = 1
        elif col_i in self.categorical_columns_dim:
            y[-1, col_i] = float(fill) / self.categorical_columns_dim[col_i]
        else:
            y[-1, col_i] = fill
        return y

    # ── Training ──────────────────────────────────────────────────────────────

    def batch_fit(self, train_loader, epochs=1000, save_every=10):
        loss_file = self._run_path("train_loss.csv")
        columns = sorted(self.execute_order)
        if loss_file:
            with open(loss_file, "w", newline="") as f:
                csv.writer(f).writerow(["epoch", "seconds"] + columns)

        for epoch in range(epochs):
            start = time.time()
            for batch_X, batch_y in train_loader:
                minibatch = batch_X.view(-1, self.dim_window + 1, self.dim_in).to(device)
                for col in self.execute_order:
                    model, optimizer = self.models[col], self.optimizers[col]
                    y_ = self._get_variable_i(batch_y, col).to(device)

                    optimizer.zero_grad()
                    loss = model.loss(minibatch, y_, bin_type=True).mean()
                    loss.backward()
                    if self.grad_clip and self.grad_clip > 0:
                        torch.nn.utils.clip_grad_norm_(model.parameters(), self.grad_clip)
                    optimizer.step()

            elapsed = time.time() - start
            row = [epoch, round(elapsed, 3)]
            for col in columns:
                self.schedulers[col].step()
                row.append(self.models[col].get_batch_loss())
                self.models[col].batch_reset()

            self.cur_epoch = epoch
            is_last = epoch == epochs - 1
            self._save_checkpoints(epoch, periodic=is_last or (epoch + 1) % save_every == 0)

            mean_loss = float(np.nanmean(row[2:])) if len(row) > 2 else float("nan")
            logger.info("epoch %d/%d  %.1fs  mean_loss=%.4f", epoch + 1, epochs, elapsed, mean_loss)
            if loss_file:
                with open(loss_file, "a", newline="") as f:
                    csv.writer(f).writerow(row)

    # ── Sampling ──────────────────────────────────────────────────────────────

    def _draw(self, col_i, context, max_tries=10):
        """Draw one column, rejecting out-of-range continuous values.

        Continuous features are normalized to [0, 1], so a draw outside that is
        the mixture density spilling past the data range. Retry a bounded number
        of times, then clamp — upstream fell back to 0, which biased every
        hard-to-sample column toward zero.
        """
        model = self.models[col_i]
        value, _ = model.sample(context)
        if col_i not in self.cont_agents:
            return value
        for _ in range(max_tries):
            if 0.0 <= float(value) <= 1.0:
                return value
            value, _ = model.sample(context)
        return torch.clamp(value, 0.0, 1.0) if torch.is_tensor(value) else min(max(value, 0.0), 1.0)

    def _new_context(self):
        return torch.zeros((self.dim_window + 1), self.dim_in).to(device)

    @staticmethod
    def _advance(context, dim_in):
        """Slide the window forward one flow, appending a fresh zero row."""
        return torch.cat((context[1:, :], torch.zeros(1, dim_in).to(device)), 0)

    def _sample_rows(self, stop, gap_fn, hour_col=0, gap_col=1, start_hour=0,
                     memory=None, label_columns=None):
        """The autoregressive row loop, shared by both sampling entry points.

        ``stop(n_rows, elapsed)`` decides when to finish; that is the only thing
        that differs between generating a row count and generating a duration.

        **Hour-of-day is derived from accumulated gaps, never drawn.** Time
        enters the feature vector twice — as the hour (column 0) and as the
        inter-arrival gap (column 1) — and ``NetflowEncoder.decode`` rebuilds
        the timestamp from the gaps alone. Drawing the hour independently
        therefore hands each flow an hour that contradicts its own timestamp:
        measured on a trained run, the two agreed 15.9% of the time (chance is
        4.2%) and were *negatively* correlated at -0.47, because every long gap
        pushes the accumulated clock further from the drawn hour. Deriving it
        keeps the pair consistent and lets a long run walk through the day.

        ``start_hour`` is the (fractional) hour of day the decoded timeline
        begins at, so the derived hour matches ``decode``'s absolute timestamps
        rather than sitting at a constant offset from them. It is fractional
        because a run starting at 07:58 reaches the next bucket two minutes in;
        rounding it to 7 would hold the derived hour a step behind for most of
        every hour.

        One residual: the hour is written before this row's own gap is drawn,
        so it lags by one inter-arrival. Fixing that would mean drawing the gap
        before the hour, which would stop the gap conditioning on time of day —
        a worse trade, since traffic rate is strongly diurnal. The lag is below
        the hour bucket for ~90% of flows.

        ``memory`` (an ``AttackMemory``) fills the derived columns at the start
        of each row from the flows generated so far, then observes the finished
        row — the same computation ``NetflowEncoder.encode`` runs on real data.
        ``label_columns`` tells it which block says whether a row is an attack.
        """
        if memory is not None and not (self.derived_columns and label_columns):
            raise ValueError("memory needs the model's derived_columns and label_columns.")
        context = self._new_context()
        rows, elapsed = [], 0.0
        while not stop(len(rows), elapsed):
            if memory is not None:
                context[-1, self.derived_columns] = torch.as_tensor(
                    memory.features(), dtype=context.dtype, device=context.device)
            for col in self.execute_order:
                if col == hour_col:
                    hour = int(start_hour + elapsed / 3600) % 24
                    self._fill_variable_i(context, col, hour / 24.0)
                    continue
                value = self._draw(col, context)
                self._fill_variable_i(context, col, value)
                if col == gap_col:
                    elapsed += gap_fn(float(value))
            if memory is not None:
                is_attack = int(torch.argmax(context[-1, label_columns])) != 0
                memory.observe(elapsed, is_attack)
            rows.append(context[-1, :].clone())
            context = self._advance(context, self.dim_in)
        return torch.stack(rows).detach().cpu().numpy()

    def sample(self, sample_num, gap_fn, hour_col=0, gap_col=1, start_hour=0,
               memory=None, label_columns=None):
        """Generate ``sample_num`` flows. Returns an ``(n, dim_in)`` array.

        ``gap_fn`` is required rather than optional: without it the hour would
        be drawn independently of the timestamps, which is the defect described
        in :meth:`_sample_rows`. Pass ``NetflowEncoder.gap_to_seconds``.
        """
        return self._sample_rows(lambda n, _: n >= sample_num, gap_fn,
                                 hour_col=hour_col, gap_col=gap_col, start_hour=start_hour,
                                 memory=memory, label_columns=label_columns)

    def time_series_sample(self, time_limit, gap_fn, hour_col=0, gap_col=1, start_hour=0,
                           memory=None, label_columns=None):
        """Generate flows until ``time_limit`` seconds of traffic have elapsed.

        ``gap_fn`` converts one normalized inter-arrival value back to seconds —
        pass ``NetflowEncoder.gap_to_seconds``. It is a callable rather than a
        scale factor because the gap encoding is logarithmic, so elapsed time
        cannot be accumulated with a multiplication.
        """
        return self._sample_rows(lambda _, elapsed: elapsed >= time_limit, gap_fn,
                                 hour_col=hour_col, gap_col=gap_col, start_hour=start_hour,
                                 memory=memory, label_columns=label_columns)

    # ── Checkpoints ───────────────────────────────────────────────────────────

    def _run_path(self, *parts):
        if self.run_dir is None:
            return None
        path = self.run_dir.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def _checkpoint_path(self, col, name):
        return self._run_path("checkpoints", f"model_{col}", f"{name}.pkl")

    def _save_checkpoints(self, epoch, periodic=False):
        if self.run_dir is None:
            return
        for col in self.execute_order:
            state = self.models[col].state_dict()
            torch.save(state, self._checkpoint_path(col, "latest"))
            if periodic:
                torch.save(state, self._checkpoint_path(col, f"ep{epoch}"))

    @staticmethod
    def _normalize_state_dict_keys(state_dict):
        """Accept checkpoints written by older versions of this code."""
        out = OrderedDict()
        for k, v in state_dict.items():
            name = k[7:] if k.startswith("module.") else k
            if name.startswith("cnn_network."):
                name = "window_cnn_network." + name[len("cnn_network.") :]
            if name.startswith("work."):
                name = "gmm_network." + name[len("work.") :]
            out[name] = v
        return out

    def load_model(self, epoch="latest"):
        """Load checkpoints. ``epoch`` may be a name or a per-column dict."""
        for col in self.execute_order:
            name = epoch[col] if isinstance(epoch, dict) else epoch
            path = self._checkpoint_path(col, name)
            if not path.exists():
                raise FileNotFoundError(f"Missing checkpoint for column {col}: {path}")
            state = torch.load(path, map_location=device, weights_only=True)
            self.models[col].load_state_dict(self._normalize_state_dict_keys(state))
            self.models[col].eval()


class STANCustomDataset(Dataset):
    """Reads the headerless windowed CSV written by ``stanlab.windowing``.

    Each line is ``(height + 1) * width`` values: ``height`` context rows
    followed by the target row.
    """

    def __init__(self, csv_path, height, width):
        self.data = pd.read_csv(csv_path, header=None, dtype=np.float32)
        self.height = height
        self.width = width
        expected = (height + 1) * width
        if self.data.shape[1] != expected:
            raise ValueError(
                f"{csv_path} has {self.data.shape[1]} columns, expected {expected} "
                f"for height={height}, width={width}."
            )

    def __getitem__(self, index):
        row = np.array(self.data.iloc[index], dtype=np.float32).reshape(self.height + 1, self.width)
        # .copy() because torch.from_numpy on a slice of a read-only frame warns.
        return torch.from_numpy(row[:-1].copy()), row[-1].copy()

    def __len__(self):
        return len(self.data.index)


class STANCustomDataLoader:
    def __init__(self, csv_path, height, width, batch_size=512):
        self.dataset = STANCustomDataset(csv_path, height, width)
        # Worker processes are unreliable on macOS with this dataset; pinned
        # memory only helps CUDA.
        workers = 0 if sys.platform == "darwin" else max(1, min(8, os.cpu_count() or 1))
        self.loader = torch.utils.data.DataLoader(
            dataset=self.dataset, batch_size=batch_size, shuffle=True,
            num_workers=workers, pin_memory=device.type == "cuda",
        )

    def get_loader(self):
        return self.loader
