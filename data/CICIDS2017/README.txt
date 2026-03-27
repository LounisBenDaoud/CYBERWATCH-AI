Place CICIDS2017 training data in this directory.

The updated training pipeline recursively loads all .csv and .parquet files under:

data/CICIDS2017/

Notes:
- The active codebase no longer trains on NSL-KDD.
- You can place the official exports here directly, or run
  `python model/download_cicids2017_sample.py` to create a local API-exported sample file.
- Run `python model/train.py` after the CICIDS2017 files are present.
- The backend will reject the old NSL-KDD-trained model artifacts until retraining completes.
