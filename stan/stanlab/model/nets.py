"""Per-column networks used by the STAN synthesizer.

Vendored from ShengzheXu/stan (``stannetflow/synthesizers/nets.py``). Each
modelled column gets its own ``SingleTaskNet``: a shared CNN encoder over the
window context, then either a mixture-density head (continuous columns) or a
linear softmax head (categorical / one-hot columns).

Local changes versus upstream:

* ``MixtureDiagNormalNetwork.forward`` sanitizes and clamps the distribution
  parameters, so a bad gradient step cannot produce ``Normal(scale=inf)`` and
  kill sampling outright.
* ``get_batch_loss`` averages the whole epoch rather than only its first batch.
"""

import math

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.distributions import Normal, OneHotCategorical

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

class SingleTaskNet(nn.Module):
    def __init__(self, dim_in, dim_out, dim_window=1, mask_mode=None, encoder_arch=None,
                 decoder_arch=None, model_tag=None, support_penalty=0.0):
        super().__init__()
        # data dimension
        self.model_tag = model_tag
        self.dim_in = dim_in
        self.dim_out = dim_out

        self.window_cnn_network = None
        self.window_fc_network = None
        self.gmm_network = None
        self.dec_network = None
        self.memory = []

        # mask
        self.mask_mode = mask_mode
        self.mask = None

        if mask_mode is None:
            self.mask = torch.ones(((dim_window+1), dim_in))
            self.mask[dim_window, :] = 0
        else:
            self.mask = torch.ones(((dim_window+1), dim_in))
            for col_i in range(len(mask_mode)):
                self.mask[dim_window, col_i] = mask_mode[col_i]

        curr_in = dim_in * dim_window if mask_mode is None else dim_in * (dim_window+1)
        if encoder_arch is not None:
            self.window_cnn_network = self.make_layers(encoder_arch)
            # Upstream hardcoded `curr_in = 96` here. That is not the CNN's
            # output size — `forward` computes `out_window` and then discards
            # it, so the decoder is fed the *flattened masked context*, whose
            # size is dim_in * (dim_window + 1). 96 is simply 16 * 6, the value
            # that expression takes for UGR'16's 16 features and a 5-row
            # window. Any other feature width raised a shape error inside
            # nn.Linear. Leaving `curr_in` as computed above is correct for
            # every width and changes nothing at 16.
        assert decoder_arch[0] in ['gmm', 'softmax'], "Unknown Decoder Type"
        self.decoder_type = decoder_arch[0]
        if self.decoder_type == 'gmm':
            self.gmm_network = MixtureDensityNetwork(curr_in, dim_out, n_components=decoder_arch[1],
                                                     support_penalty=support_penalty)
        else: #softmax
            self.dec_network = self.make_decs(curr_in, dim_out, hidden_dim=decoder_arch[1], is_onehot=True)

    def forward(self, x):
        # print('forward x', x.shape)
        # print('example x', x[0])
        out = self.make_mask(x)

        if self.window_cnn_network is not None:
            # out_window = out[:, :-1, :]
            # out_row = out[:, -1, :]

            # NOTE: out_window is computed and then dropped — the line below
            # re-flattens `out`, not `out_window`. This is upstream behaviour,
            # kept deliberately: wiring the encoder in is an architecture
            # change, not a bug fix, and it does not belong in a commit about
            # feature layout. See README § Provenance.
            out_window = torch.unsqueeze(out, 1)
            out_window = self.window_cnn_network(out_window)
            out_window = out_window.view(out_window.size()[0], -1)

            # reslink
            # out_row = F.relu(self.window_fc(out_row))
            # print(out.shape)
            # out = torch.cat((out_window, out_row), 1)
            # print(out_window.shape)
            # print(out_row.shape)
            # print(out.shape)
            # input()

        out = out.view(out.size()[0], -1)
        if self.gmm_network is not None:
            pi, normal = self.gmm_network(out)
            return pi, normal
        else:
            out = self.dec_network(out)
            # print('dec_out', out)
            return out
    
    def loss(self, x, y, y_reshape_func=None, bin_type=False):
        if self.decoder_type == 'gmm':
            pi, normal = self.forward(x)
            if bin_type:
                batch_loss = self.gmm_network.bin_loss(pi, normal, y)
            else:
                batch_loss = self.gmm_network.loss(pi, normal, y)
        else:
            out = self.forward(x)
            # print('model_tag',self.model_tag, y.shape, 'y_type', type(y), y)
            # input()
            if y.size()[1] > 1:
                y = torch.max(y, 1)[1].long()
            else:
                if y_reshape_func is not None:
                    y = y_reshape_func(y)
                y = y.long().squeeze(1)
            # print('out', out)
            # print('fixed', y)
            y = y.to(out.device)
            batch_loss = torch.nn.CrossEntropyLoss()(out, y)
            
        self.memory.append(batch_loss.cpu().detach().numpy())
        # print('batch_loss', batch_loss.detach().numpy())
        return batch_loss
    
    def batch_reset(self):
        self.memory = []
    
    def get_batch_loss(self):
        """Mean loss over every batch seen since the last ``batch_reset``.

        Upstream returned ``self.memory[0]`` — the first batch only — which made
        the logged training curve nearly meaningless.
        """
        if not self.memory:
            return float("nan")
        return float(np.mean(self.memory))
        
    def sample(self, x):
        x = torch.unsqueeze(x, 0) 
        if self.decoder_type == 'gmm':
            pi, normal = self.forward(x)
            return self.gmm_network.sample(pi, normal)
        else:
            out = self.forward(x)
            return self.softmax_sample(out)

    def make_mask(self, x):
        if self.mask_mode is None:
            x = x[:, :-self.dim_in]
            # x = x * self.mask
        else:
            x = x.to(device) * self.mask.to(device)
        return x

    def make_layers(self, cfg, batch_norm=True):
        layers = []
        in_channels = 1
        # print(cfg)
        for v in cfg:
            if v == 'M':
                layers += [nn.MaxPool2d(kernel_size=2, stride=2)]
            else:
                conv2d = nn.Conv2d(in_channels, v, kernel_size=3, padding=1)
                if batch_norm:
                    layers += [conv2d, nn.BatchNorm2d(v), nn.ReLU(inplace=True)]
                else:
                    layers += [conv2d, nn.ReLU(inplace=True)]
                in_channels = v
        return nn.Sequential(*layers)

    def make_decs(self, input_dim, output_dim, hidden_dim=100, is_onehot=True):
        if is_onehot:
            dec_layer = nn.Sequential(
                #nn.Linear(input_num, hidden_num),
                #nn.ReLU(inplace=True),
                #nn.Linear(hidden_num, output_num),
                nn.Linear(input_dim, output_dim),
                # nn.Softmax()
            )
        else:
            dec_layer = nn.Sequential(
                nn.Linear(input_dim, hidden_dim),
                nn.ReLU(inplace=True),
                nn.Linear(hidden_dim, output_dim),
                nn.ReLU(inplace=True)
            )
        return dec_layer
    
    def softmax_sample(self, out):
        probs = F.softmax(out, dim=1)
        dist = torch.distributions.Categorical(probs)
        sample = dist.sample().data.tolist()[0]
        # print(out, probs, dist, sample)
        # input()
        return sample, dist


class MixtureDensityNetwork(nn.Module):
    """
    Mixture density network.

    [ Bishop, 1994 ]

    Parameters
    ----------
    dim_in: int; dimensionality of the covariates
    dim_out: int; dimensionality of the response variable
    n_components: int; number of components in the mixture model
    """
    def __init__(self, dim_in, dim_out, n_components, support_penalty=0.0):
        super().__init__()
        #: Weight on the out-of-[0,1] mass penalty; 0 reproduces upstream.
        self.support_penalty = float(support_penalty)
        self.pi_network = CategoricalNetwork(dim_in, n_components)
        self.normal_network = MixtureDiagNormalNetwork(dim_in, dim_out,
                                                       n_components)

    def forward(self, x):
        return self.pi_network(x), self.normal_network(x)

    def manual_logsumexp(self, x, dim=1):
        return torch.log(torch.sum(torch.exp(x), dim=dim)+1e-10)

    def cdf_func(self, sigma, mu, value):
        return 0.5 * (1 + torch.erf((value - mu) * sigma.reciprocal() / math.sqrt(2)))

    def out_of_support_mass(self, pi, normal):
        """Mixture probability mass outside [0, 1], per context.

        Every continuous feature is normalized into [0, 1], but the mixture is
        unbounded, so it can and does place mass where no value can exist.
        Measured on a trained gap head: **26.8%**. Retained as a diagnostic —
        it is what located the train/sample mismatch in :meth:`bin_loss` — and
        as an optional penalty, which is off by default.

        That mass is not inert. ``STANSynthesizer._draw`` rejects out-of-range
        draws and retries, which is truncation — and truncating a component
        that straddles zero pushes its mass to the *right*. Inter-arrival gaps
        have a normalized median of 0.005, sitting hard against the lower
        bound, so the spill inflates precisely the small gaps that dominate the
        data. It is why training longer made sampled pacing worse while the
        likelihood improved: sharper components spill more, and ``bin_loss``
        never sees it.
        """
        lo = normal.cdf(torch.zeros_like(normal.loc))
        hi = 1.0 - normal.cdf(torch.ones_like(normal.loc))
        return torch.sum(pi.probs * (lo + hi).sum(dim=2), dim=1)

    def bin_loss(self, pi, normal, y):
        """Binned likelihood: the probability each component puts in y's bin.

        Left as upstream had it, deliberately. This head has a known defect —
        generated inter-arrival gaps run ~2.2x long, stretching the sampled
        timeline — and the cause is understood: every continuous feature is
        normalized into [0, 1] and several pile against the lower bound (the
        normalized median gap is 0.005), but a Gaussian mixture is unbounded,
        so 26.8% of the fitted mass lands outside the range. The sampler
        rejects and retries those draws, which truncates, and truncating a
        component that straddles zero pushes its mass to the right.

        Four fixes were tried and measured against a real 41.7 s/flow; every
        one made pacing *worse* than the 70.2 s/flow this loss gives:

        ===========================  ========  ========  =========
        variant                       gap p90    s/flow    hour CV
        ===========================  ========  ========  =========
        this loss (baseline)             1.67      70.2       0.60
        4x the training epochs              -     127.6       0.67
        + out-of-support penalty            -      88.6       0.78
        truncated to [0, 1]             25.30     377.1       0.48
        truncated + penalty            530.38     213.5       0.48
        ===========================  ========  ========  =========

        Truncation is the principled correction — it makes the fitted density
        the one the sampler draws from — and it did fix the median inflation
        (0.121 -> 0.083). But dividing by the mass a component keeps inside
        [0, 1] *rewards* components that flee the range and leave a sliver
        behind, since the divisor goes to zero. The penalty was meant to stop
        that flight; together they were worse still, because the penalty also
        drags components off a boundary the data genuinely occupies.

        The conclusion is that this is the wrong distribution family, not a
        loss bug: [0, 1] data massed at a boundary wants a Beta or
        logit-normal mixture. That is a real modelling change and is not
        implemented. See README "Known defects".
        """
        binwidth = 1.0/200 /2.0
        y = y.unsqueeze(1).expand_as(normal.loc)
        loglik = normal.cdf(y + binwidth) - normal.cdf(y - binwidth)
        loglik = torch.prod(loglik, dim=2)
        loss = -torch.log(torch.sum(pi.probs * loglik, dim=1)+1e-10)
        if self.support_penalty:
            loss = loss + self.support_penalty * self.out_of_support_mass(pi, normal)
        return torch.mean(loss)

    def loss(self, pi, normal, y):
        y = y.to(device)
        loglik = normal.log_prob(y.unsqueeze(1).expand_as(normal.loc))
        loglik = torch.sum(loglik, dim=2)
        # loss = -torch.logsumexp(torch.log(pi.probs) + loglik, dim=1)
        loss = -self.manual_logsumexp(torch.log(pi.probs) + loglik, dim=1)
        return torch.mean(loss)

    def sample(self, pi, normal):
        # pi, normal = self.forward(x)
        samples = torch.sum(pi.sample().unsqueeze(2) * normal.sample(), dim=1)
        return samples, normal


class MixtureDiagNormalNetwork(nn.Module):

    def __init__(self, in_dim, out_dim, n_components, hidden_dim=None):
        super().__init__()
        self.n_components = n_components
        if hidden_dim is None:
            hidden_dim = in_dim
        self.network = nn.Sequential(
            nn.Linear(in_dim, hidden_dim),
            nn.ELU(),
            nn.Linear(hidden_dim, 2 * out_dim * n_components),
        )

    def forward(self, x):
        params = self.network(x)
        # print(params)
        # input()
        mean, sd = torch.split(params, params.shape[1] // 2, dim=1)
        # Clamp and sanitize distribution parameters to avoid invalid Normal scales.
        mean = torch.nan_to_num(mean, nan=0.0, posinf=0.0, neginf=0.0)
        sd = torch.nan_to_num(sd, nan=0.0, posinf=7.0, neginf=-7.0)
        sd = torch.clamp(sd, min=-7.0, max=7.0)
        mean = torch.stack(mean.split(mean.shape[1] // self.n_components, 1))
        sd = torch.stack(sd.split(sd.shape[1] // self.n_components, 1))
        scale = F.softplus(sd) + 1e-4
        scale = torch.nan_to_num(scale, nan=1e-3, posinf=1e3, neginf=1e-3)
        scale = torch.clamp(scale, min=1e-4, max=1e3)
        return Normal(mean.transpose(0, 1), scale.transpose(0, 1))

class CategoricalNetwork(nn.Module):

    def __init__(self, in_dim, out_dim, hidden_dim=None):
        super().__init__()
        if hidden_dim is None:
            hidden_dim = in_dim
        self.network = nn.Sequential(
            nn.Linear(in_dim, hidden_dim),
            nn.ELU(),
            nn.Linear(hidden_dim, out_dim)
        )

    def forward(self, x):
        params = self.network(x)
        return OneHotCategorical(logits=params)
