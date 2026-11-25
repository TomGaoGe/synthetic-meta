"""Sequence classifiers over each host's last WINDOW flows.

For every flow i the input is the feature vectors of flows i-WINDOW+1 .. i of the same trace (left-
padded at the trace start, with a 0/1 "real flow" channel), and the target is flow i's class. The
model only ever sees the current flow and earlier ones, as a live detector would.

Architectures (same input, same output):
    gru          reads the window flow by flow, carrying a memory forward
    tcn          stacked causal dilated 1-D convolutions (pattern detectors slid along the window)
    transformer  self-attention: every flow in the window can attend to every other
    bag          order-blind control: per-flow MLP, then mean/max pooled over the window

With only a handful of attacking hosts to learn from, these overfit within an epoch or two, so
training has knobs against memorising hosts (see SeqClassifier): dropout, weight decay, Gaussian
feature noise, and random window truncation (which also mimics the first flows of an attack).
"""
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import f1_score
from torch import nn

from modeling.data import CLASSES
from pipeline.features import WINDOW

DEVICE = "mps" if torch.backends.mps.is_available() else "cpu"


class Windows:
    """Builds (batch, WINDOW, features + 1) tensors on demand from one sorted flow table."""

    def __init__(self, df: pd.DataFrame, features: list[str], mean: np.ndarray, std: np.ndarray, w: int = WINDOW):
        self.x = ((df[features].to_numpy(np.float32) - mean) / std).astype(np.float32)
        pos = df.groupby("trace_id", sort=False).cumcount().to_numpy()
        self.trace_start = np.arange(len(df)) - pos
        self.offsets = np.arange(w - 1, -1, -1)
        self.y = df["y_class"].to_numpy()

    def __len__(self) -> int:
        return len(self.x)

    def batch(self, rows: np.ndarray, rng: np.random.Generator | None = None,
              noise: float = 0.0, truncate: float = 0.0) -> torch.Tensor:
        """Windows ending at `rows`. With an rng (training only): add N(0, noise) to real flows'
        features, and with probability `truncate` keep only a random-length suffix of the window."""
        idx = rows[:, None] - self.offsets[None, :]
        valid = idx >= self.trace_start[rows][:, None]
        if rng is not None and truncate > 0:
            w = len(self.offsets)
            keep = np.where(rng.random(len(rows)) < truncate, rng.integers(1, w + 1, len(rows)), w)
            valid &= np.arange(w)[None, :] >= (w - keep)[:, None]
        x = self.x[np.maximum(idx, 0)]
        if rng is not None and noise > 0:
            x = x + rng.normal(0, noise, x.shape).astype(np.float32)
        x = x * valid[..., None]
        return torch.from_numpy(np.concatenate([x, valid[..., None].astype(np.float32)], axis=-1))


class GRUNet(nn.Module):
    def __init__(self, d_in: int, d: int, dropout: float):
        super().__init__()
        self.inp = nn.Sequential(nn.Linear(d_in, d), nn.ReLU(), nn.Dropout(dropout))
        self.rnn = nn.GRU(d, d, batch_first=True)
        self.out = nn.Sequential(nn.Dropout(dropout), nn.Linear(d, len(CLASSES)))

    def forward(self, x):
        h, _ = self.rnn(self.inp(x))
        return self.out(h[:, -1])


class TCNNet(nn.Module):
    def __init__(self, d_in: int, d: int, dropout: float, dilations=(1, 2, 4, 8)):
        super().__init__()
        self.inp = nn.Conv1d(d_in, d, 1)
        self.convs = nn.ModuleList(nn.Conv1d(d, d, 3, dilation=k) for k in dilations)
        self.dilations, self.drop = dilations, nn.Dropout(dropout)
        self.out = nn.Linear(d, len(CLASSES))

    def forward(self, x):
        h = self.inp(x.transpose(1, 2))
        for conv, k in zip(self.convs, self.dilations):
            h = h + self.drop(torch.relu(conv(nn.functional.pad(h, (2 * k, 0)))))  # left pad = causal
        return self.out(self.drop(h[:, :, -1]))


class TransformerNet(nn.Module):
    def __init__(self, d_in: int, d: int, dropout: float, w: int = WINDOW):
        super().__init__()
        self.inp, self.pos = nn.Linear(d_in, d), nn.Parameter(torch.zeros(1, w, d))
        layer = nn.TransformerEncoderLayer(d, nhead=4, dim_feedforward=2 * d, dropout=dropout, batch_first=True)
        self.enc = nn.TransformerEncoder(layer, num_layers=2, enable_nested_tensor=False)  # nested path is unsupported on MPS
        self.out = nn.Sequential(nn.Dropout(dropout), nn.Linear(d, len(CLASSES)))

    def forward(self, x):
        pad = x[:, :, -1] == 0  # the "real flow" channel; padded slots are ignored
        h = self.enc(self.inp(x) + self.pos, src_key_padding_mask=pad)
        return self.out(h[:, -1])


class BagNet(nn.Module):
    """Sees the same 32 flows but not their order."""

    def __init__(self, d_in: int, d: int, dropout: float):
        super().__init__()
        self.flow = nn.Sequential(nn.Linear(d_in, d), nn.ReLU(), nn.Dropout(dropout), nn.Linear(d, d), nn.ReLU())
        self.out = nn.Sequential(nn.Dropout(dropout), nn.Linear(3 * d, d), nn.ReLU(), nn.Linear(d, len(CLASSES)))

    def forward(self, x):
        valid = x[:, :, -1:]
        h = self.flow(x) * valid
        mean = h.sum(1) / valid.sum(1).clamp(min=1)
        mx = h.masked_fill(valid == 0, -1e4).max(1).values
        return self.out(torch.cat([h[:, -1], mean, mx], dim=1))


ARCHS = {"gru": GRUNet, "tcn": TCNNet, "transformer": TransformerNet, "bag": BagNet}

# The first run's settings (no regularisation), kept so it can be reproduced.
UNREGULARISED = dict(d=64, dropout=0.0, weight_decay=0.0, noise=0.0, truncate=0.0, stop_on="loss", patience=3)


class SeqClassifier:
    """fit(train, val) / predict_proba(df), like the baselines.

    Each epoch uses every attack window plus `benign_ratio` times as many random benign windows,
    with sqrt-inverse-frequency class weights. Early stopping keeps the epoch with the best
    validation score: macro-F1 over the attack classes ("f1", default) or cross-entropy ("loss").
    """
    BATCH, LR, MAX_EPOCHS = 1024, 1e-3, 20
    MAX_EPOCH_ROWS = 150_000  # caps epoch size on large training sets; the baseline's epochs are smaller

    def __init__(self, arch: str, features: list[str], seed: int = 0, d: int = 64, dropout: float = 0.2,
                 weight_decay: float = 1e-2, noise: float = 0.1, truncate: float = 0.5,
                 stop_on: str = "f1", patience: int = 4, benign_ratio: int = 10, verbose: bool = True):
        self.arch, self.features, self.seed = arch, features, seed
        self.d, self.dropout, self.weight_decay, self.noise, self.truncate = d, dropout, weight_decay, noise, truncate
        self.stop_on, self.patience, self.benign_ratio, self.verbose = stop_on, patience, benign_ratio, verbose

    def fit(self, train: pd.DataFrame, val: pd.DataFrame) -> "SeqClassifier":
        torch.manual_seed(self.seed)
        rng = np.random.default_rng(self.seed)
        x = train[self.features].to_numpy(np.float32)
        self.mean, self.std = x.mean(0), np.maximum(x.std(0), 1e-6)
        tr, va = (Windows(d, self.features, self.mean, self.std) for d in (train, val))
        self.net = ARCHS[self.arch](len(self.features) + 1, self.d, self.dropout).to(DEVICE)
        opt = torch.optim.AdamW(self.net.parameters(), lr=self.LR, weight_decay=self.weight_decay)

        attack, benign = np.flatnonzero(tr.y != 0), np.flatnonzero(tr.y == 0)
        va_rows = np.concatenate([np.flatnonzero(va.y != 0),
                                  rng.choice(np.flatnonzero(va.y == 0), min(50_000, int((va.y == 0).sum())), replace=False)])
        best, best_state, bad = -np.inf, None, 0
        for epoch in range(self.MAX_EPOCHS):
            rows = np.concatenate([attack, rng.choice(benign, min(len(benign), self.benign_ratio * len(attack)), replace=False)])
            if len(rows) > self.MAX_EPOCH_ROWS:
                rows = rng.choice(rows, self.MAX_EPOCH_ROWS, replace=False)
            rng.shuffle(rows)
            weight = torch.tensor(np.bincount(tr.y[rows], minlength=len(CLASSES)) / len(rows), dtype=torch.float32)
            weight = torch.where(weight > 0, weight, torch.ones_like(weight)) ** -0.5
            loss_fn = nn.CrossEntropyLoss(weight=(weight / weight.mean()).to(DEVICE))
            self.net.train()
            for i in range(0, len(rows), self.BATCH):
                b = rows[i:i + self.BATCH]
                xb = tr.batch(b, rng, self.noise, self.truncate).to(DEVICE)
                loss = loss_fn(self.net(xb), torch.from_numpy(tr.y[b]).to(DEVICE))
                opt.zero_grad()
                loss.backward()
                opt.step()
            score, val_loss, val_f1 = self._score(va, va_rows)
            if self.verbose:
                print(f"    {self.arch} seed={self.seed} epoch {epoch + 1}/{self.MAX_EPOCHS} "
                      f"val_loss={val_loss:.4f} val_f1={val_f1:.3f}", flush=True)
            if score > best + 1e-4:
                best, bad, self.best_epoch = score, 0, epoch + 1
                best_state = {k: v.detach().clone() for k, v in self.net.state_dict().items()}
            else:
                bad += 1
                if bad >= self.patience:
                    break
        self.net.load_state_dict(best_state)
        self.best_score = best
        self.epochs = epoch + 1
        return self

    @torch.no_grad()
    def _logits(self, win: Windows, rows: np.ndarray) -> torch.Tensor:
        self.net.eval()
        return torch.cat([self.net(win.batch(rows[i:i + 8192]).to(DEVICE)).float().cpu()
                          for i in range(0, len(rows), 8192)])

    def _score(self, win: Windows, rows: np.ndarray) -> tuple[float, float, float]:
        logits, y = self._logits(win, rows), win.y[rows]
        loss = float(nn.functional.cross_entropy(logits, torch.from_numpy(y)))
        attack_classes = sorted(set(y) - {0})
        f1 = float(f1_score(y, logits.argmax(1).numpy(), labels=attack_classes, average="macro", zero_division=0))
        return (f1 if self.stop_on == "f1" else -loss), loss, f1

    def save(self, path, **extra) -> None:
        """Weights plus everything needed to rebuild the model and its inputs (one .pt file)."""
        torch.save({"arch": self.arch, "features": list(self.features), "classes": list(CLASSES),
                    "d": self.d, "dropout": self.dropout, "mean": self.mean, "std": self.std,
                    "window": WINDOW, "state_dict": {k: v.cpu() for k, v in self.net.state_dict().items()},
                    **extra}, path)

    @classmethod
    def load(cls, path) -> tuple["SeqClassifier", dict]:
        """Inverse of save(): returns (model ready for predict_proba, the saved checkpoint dict)."""
        ckpt = torch.load(path, map_location="cpu", weights_only=False)
        for c in ckpt["classes"][len(CLASSES):]:  # classes added at training time (e.g. lab tactics)
            CLASSES.append(c)
        model = cls(ckpt["arch"], ckpt["features"], d=ckpt["d"], dropout=ckpt["dropout"], verbose=False)
        model.mean, model.std = ckpt["mean"], ckpt["std"]
        model.net = ARCHS[ckpt["arch"]](len(ckpt["features"]) + 1, ckpt["d"], ckpt["dropout"]).to(DEVICE)
        model.net.load_state_dict(ckpt["state_dict"])
        model.net.eval()
        return model, ckpt

    def predict_proba(self, df: pd.DataFrame) -> np.ndarray:
        win = Windows(df, self.features, self.mean, self.std)
        return torch.softmax(self._logits(win, np.arange(len(win))), dim=1).numpy()
