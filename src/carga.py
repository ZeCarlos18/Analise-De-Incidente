"""Lê o log JSON Lines (gzip) e grava dados/eventos.parquet."""
import sys, glob
import pandas as pd

def main(caminho=None):
    caminho = caminho or sorted(glob.glob("dados/*.jsonl.gz"))[0]
    df = pd.read_json(caminho, lines=True, compression="gzip")
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True).dt.tz_localize(None)
    for c in ["level", "service", "environment", "host", "country", "method", "event"]:
        df[c] = df[c].astype("category")
    df.to_parquet("dados/eventos.parquet", index=False)
    print(len(df), "eventos", df.timestamp.min(), "->", df.timestamp.max())

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
