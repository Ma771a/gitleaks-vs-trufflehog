import sys

import pandas as pd
from tabulate import tabulate

from config import (
    DISAGREEMENT_SUMMARY_FILE,
    DISCORDANT_FILE,
    FALSE_POSITIVES_FILE,
    FP_BREAKDOWN_FILE,
)


def main():
    if not DISAGREEMENT_SUMMARY_FILE.exists():
        print("[!] Disagreement files not found. Run 'make evaluate' first.")
        sys.exit(1)

    df_sum = pd.read_csv(DISAGREEMENT_SUMMARY_FILE)
    print("\n" + "=" * 100)
    print("        DISAGREEMENT BREAKDOWN (by Dataset / Secret Type / Encoding / History State)")
    print("=" * 100)
    if not df_sum.empty:
        print(tabulate(df_sum, headers="keys", tablefmt="grid", showindex=False))
    else:
        print("No ground-truth comparisons available.")

    if DISCORDANT_FILE.exists():
        df_disc = pd.read_csv(DISCORDANT_FILE)
        print(f"\nTotal discordant secrets (detected by exactly one scanner): {len(df_disc)}")
        if not df_disc.empty:
            cols = ["dataset", "repo", "secret_type", "encoding", "history_state", "outcome", "file_path"]
            print(tabulate(df_disc[cols].head(25), headers="keys", tablefmt="grid", showindex=False))
            if len(df_disc) > 25:
                print(f"  ... showing 25 of {len(df_disc)} rows (see '{DISCORDANT_FILE}').")

    if FP_BREAKDOWN_FILE.exists():
        df_fpb = pd.read_csv(FP_BREAKDOWN_FILE)
        print("\n" + "=" * 100)
        print("        FALSE POSITIVE / UNMATCHED FINDING BREAKDOWN")
        print("=" * 100)
        if not df_fpb.empty:
            print(tabulate(df_fpb, headers="keys", tablefmt="grid", showindex=False))
        else:
            print("Zero false positives recorded.")

    if FALSE_POSITIVES_FILE.exists():
        df_fp = pd.read_csv(FALSE_POSITIVES_FILE)
        real_fps = df_fp[df_fp["repo_group"].isin(["clean_baseline", "real_benchmark"])]
        if not real_fps.empty:
            print("\n" + "=" * 100)
            print("        REAL-WORLD FINDINGS FOR MANUAL TRIAGE (Flask & WrongSecrets)")
            print("=" * 100)
            cols = ["repo", "scanner", "secret_type", "file_path", "line_number", "secret_preview"]
            print(tabulate(real_fps[cols].head(30), headers="keys", tablefmt="grid", showindex=False))
            if len(real_fps) > 30:
                print(f"  ... showing 30 of {len(real_fps)} rows (see '{FALSE_POSITIVES_FILE}').")


if __name__ == "__main__":
    main()