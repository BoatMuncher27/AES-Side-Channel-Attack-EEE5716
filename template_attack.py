"""
Profiled (template) attack - grad-only requirement.

Builds a Hamming-weight template (per key byte position) from traces of
OTHER keys whose keys are known, then attacks a target key's traces and
compares how many traces it needs against the CPA attack in cpa_attack.py.

    "Graduate students will additionally implement a profiled attack
    (template attack or a neural network) that learns the leakage from
    keys other than the attacked one, and compare the number of traces it
    needs with their CPA."
    "In the profiled attack, do not use any trace of the attacked key for
    profiling."

Method (classic Gaussian template attack with pooled covariance):
  1. Profiling: for a chosen byte position i, pool traces from several
     *other* keys (known keys, used only to label each trace with its
     Hamming-weight class -- this is what "profiled" means, it is not
     cheating on the target key). Label each trace with
         v = InvSBox(ciphertext[i] XOR true_key_byte_i)
         class = HW(v)   in {0, ..., 8}
     Select a handful of points of interest (POIs) with the highest
     signal-to-noise ratio between classes, then fit one mean vector per
     class and a single pooled covariance matrix (shared across classes --
     the standard "pooled covariance" template attack; it needs far less
     profiling data per class than a separate covariance per class).
  2. Attack: for a trace from the target key and every key-byte guess k,
     predict the class implied by k and ciphertext[i], evaluate the
     Gaussian log-likelihood of the trace's POIs under that class's
     template, and accumulate the log-likelihood across all attack traces.
     The guess with the highest total log-likelihood wins.

Usage:
    python template_attack.py <data_root> <target_key_hex> \
        --n-pois 20 --profile-traces-per-key 3000 --max-profile-keys 8 \
        --attack-n-list 10 20 50 100 200 500 --repeats 10 \
        --compare-cpa --model hd --out results/template_vs_cpa.csv
"""
import argparse
import csv
import os

import numpy as np

from aes_tools import INV_SBOX, HW
from leakage import shiftrows_src
from cpa_attack import attack_byte
from leakage import shiftrows_src
from utils import list_key_folders, load_key_folder, true_round10_key



def labels_for_folder(folder, byte_index, n_traces=None):
    traces, pt, ct, key_hex = load_key_folder(folder, n_traces=n_traces)

    true_k10 = true_round10_key(key_hex)

    ct_byte = ct[:, byte_index].astype(np.uint8)
    partner_byte = ct[:, shiftrows_src(byte_index)].astype(np.uint8)

    v = INV_SBOX[ct_byte ^ true_k10[byte_index]]

    # Hamming distance leakage model
    classes = HW[v ^ partner_byte].astype(int)

    return np.asarray(traces, dtype=np.float32), classes


def build_profile_data(profile_folders, byte_index, n_traces_per_key=3000):
    """Concatenate (traces, class labels) across several known-key folders."""
    all_traces, all_classes = [], []
    
    for folder in profile_folders:
        tr, cl = labels_for_folder(folder, byte_index, n_traces=n_traces_per_key)
        all_traces.append(tr)
        all_classes.append(cl)
        
    return np.concatenate(all_traces, axis=0), np.concatenate(all_classes, axis=0)


def select_pois(traces, classes, n_pois=20, n_classes=9, spacing=5):
    """Pick the n_pois sample points with highest between-class SNR.

    SNR(t) = var(class means at t) / mean(within-class variance at t)

    A minimum `spacing` between chosen points avoids picking a cluster of
    neighbouring samples that all carry the same information.
    """
    means = np.zeros((n_classes, traces.shape[1]))
    vars_ = np.zeros((n_classes, traces.shape[1]))
    for c in range(n_classes):
        sel = traces[classes == c]
        if len(sel) == 0:
            continue
        means[c] = sel.mean(axis=0)
        vars_[c] = sel.var(axis=0)
    snr = means.var(axis=0) / np.maximum(vars_.mean(axis=0), 1e-9)

    order = np.argsort(snr)[::-1]
    chosen = []
    for idx in order:
        if all(abs(int(idx) - c) >= spacing for c in chosen):
            chosen.append(int(idx))
        if len(chosen) == n_pois:
            break
    return np.array(sorted(chosen))


def fit_templates(traces_poi, classes, n_classes=9):
    """Pooled-covariance Gaussian template: one mean per class, one shared covariance."""
    n_pois = traces_poi.shape[1]
    means = np.zeros((n_classes, n_pois))
    pooled_cov = np.zeros((n_pois, n_pois))
    n_total = 0
    for c in range(n_classes):
        sel = traces_poi[classes == c]
        if len(sel) < 2:
            continue
        means[c] = sel.mean(axis=0)
        centered = sel - means[c]
        pooled_cov += centered.T @ centered
        n_total += len(sel)
    pooled_cov /= max(n_total - n_classes, 1)
    pooled_cov += 1e-6 * np.eye(n_pois)  # ridge for numerical stability
    inv_cov = np.linalg.inv(pooled_cov)
    sign, logdet = np.linalg.slogdet(pooled_cov)
    return means, inv_cov, logdet


def log_mvn_pdf_all_classes(X, means, inv_cov, logdet):
    """log N(x; mean_c, cov) for every trace x in X and every class c.

    X: (n_traces, n_pois). Returns (n_classes, n_traces).
    """
    n_pois = X.shape[1]
    const = -0.5 * (n_pois * np.log(2 * np.pi) + logdet)
    out = np.zeros((means.shape[0], X.shape[0]))
    for c in range(means.shape[0]):
        d = X - means[c]
        out[c] = const - 0.5 * np.einsum("ij,jk,ik->i", d, inv_cov, d)
    return out


def attack_byte_template(target_traces_poi, ct_byte, ct_partner_byte, means, inv_cov, logdet):
    class_ll = log_mvn_pdf_all_classes(target_traces_poi, means, inv_cov, logdet)

    ct_byte = ct_byte.astype(np.uint8)
    ct_partner_byte = ct_partner_byte.astype(np.uint8)

    total_ll = np.zeros(256)

    for k in range(256):
        v = INV_SBOX[ct_byte ^ k]

        # Predict Hamming distance for this key guess
        pred_class = HW[v ^ ct_partner_byte]

        total_ll[k] = class_ll[
            pred_class, 
            np.arange(len(ct_byte))
        ].sum()

    best = int(np.argmax(total_ll))

    return best, total_ll


def run_profiled_attack(data_root, target_key_hex, byte_indices=range(16),
                         n_pois=20, profile_traces_per_key=3000, max_profile_keys=None,
                         attack_n_list=(50, 100, 200, 500, 1000), repeats=10, seed=0,
                         cpa_model="hd", verbose=True):
    folders = list_key_folders(data_root)
    if target_key_hex not in folders:
        raise ValueError(f"target key {target_key_hex} not found under {data_root}")
    target_folder = folders[target_key_hex]

    # Hard safety check: never let the attacked key's folder into profiling.
    profile_keys = [k for k in folders if k != target_key_hex]
    
    if max_profile_keys:
        profile_keys = profile_keys[:max_profile_keys]
        
    profile_folders = [folders[k] for k in profile_keys]
    assert target_folder not in profile_folders

    target_traces_full, target_pt, target_ct, _ = load_key_folder(target_folder, mmap=True)
    true_k10 = true_round10_key(target_key_hex)
    n_available = target_traces_full.shape[0]
    rng = np.random.default_rng(seed)

    results = {N: {"template": {"rank": [], "success": []}, "cpa": {"rank": [], "success": []}} for N in attack_n_list}

    for byte_index in byte_indices:
        
        if verbose:
            print(f"\n--- byte {byte_index} ---")
            
        profile_traces, profile_classes = build_profile_data(profile_folders, byte_index, n_traces_per_key=profile_traces_per_key)
        pois = select_pois(profile_traces, profile_classes, n_pois=n_pois)
        means, inv_cov, logdet = fit_templates(profile_traces[:, pois], profile_classes)

        for N in attack_n_list:
            for rep in range(repeats):
                idx = rng.choice(n_available, size=N, replace=False)
                idx.sort()
                traces = np.asarray(target_traces_full[idx], dtype=np.float32)
                ct_byte = target_ct[idx, byte_index]

                ct_partner_byte = target_ct[idx, shiftrows_src(byte_index)]

                best_t, ll = attack_byte_template(
                    traces[:, pois],
                    ct_byte,
                    ct_partner_byte,
                    means,
                    inv_cov,
                    logdet
                )
                
                order_t = np.argsort(ll)[::-1]
                rank_t = int(np.where(order_t == true_k10[byte_index])[0][0])
                results[N]["template"]["rank"].append(rank_t)
                results[N]["template"]["success"].append(int(rank_t == 0))

                cpa_partner = ct_partner_byte if cpa_model == "hd" else None

                _, peaks, _ = attack_byte(
                    traces,
                    ct_byte,
                    model=cpa_model,
                    ct_partner_byte=cpa_partner
                )
                
                order_c = np.argsort(peaks)[::-1]
                rank_c = int(np.where(order_c == true_k10[byte_index])[0][0])
                results[N]["cpa"]["rank"].append(rank_c)
                results[N]["cpa"]["success"].append(int(rank_c == 0))

        if verbose:
            for N in attack_n_list:
                t_sr = np.mean(results[N]["template"]["success"])
                c_sr = np.mean(results[N]["cpa"]["success"])
                print(f"  N={N:5d}  template success={t_sr:.2f}  cpa success={c_sr:.2f}")

    summary = []
    for N in attack_n_list:
        summary.append({
            "N": N,
            "template_success_rate": float(np.mean(results[N]["template"]["success"])),
            "template_guessing_entropy": float(np.mean(results[N]["template"]["rank"])),
            "cpa_success_rate": float(np.mean(results[N]["cpa"]["success"])),
            "cpa_guessing_entropy": float(np.mean(results[N]["cpa"]["rank"])),
        })
    return summary

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("data_root")
    ap.add_argument("target_key_hex")
    ap.add_argument("--byte-indices", type=int, nargs="+", default=list(range(16)))
    ap.add_argument("--n-pois", type=int, default=20)
    ap.add_argument("--profile-traces-per-key", type=int, default=3000)
    ap.add_argument("--max-profile-keys", type=int, default=None)
    ap.add_argument("--attack-n-list", type=int, nargs="+", default=[50, 100, 200, 500, 1000])
    ap.add_argument("--repeats", type=int, default=10)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--model", choices=["hw", "hd"], default="hd", help="leakage model used for the CPA side of the comparison")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    
    summary = run_profiled_attack(
        args.data_root, 
        args.target_key_hex, 
        byte_indices=args.byte_indices,
        n_pois=args.n_pois, 
        profile_traces_per_key=args.profile_traces_per_key,
        max_profile_keys=args.max_profile_keys, 
        attack_n_list=args.attack_n_list,
        repeats=args.repeats, 
        seed=args.seed, 
        cpa_model=args.model
    )

    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
            w.writeheader()
            w.writerows(summary)
        print(f"wrote {args.out}")