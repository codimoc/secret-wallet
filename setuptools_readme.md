# Building and Testing with Setuptools

Use the virtual environment to build and test the project:

```bash
source .venv/bin/activate
python -m build
which secret_wallet
secret_wallet version
pytest
```

## Command Reference

| Command | Description |
| --- | --- |
| `source .venv/bin/activate` | Activate the Python virtual environment. |
| `python -m build` | Invoke `setup.py` (`setuptools`) and build the distribution packages. |
| `which secret_wallet` | Verify that `secret_wallet` points to the executable inside `.venv` (useful for testing). |
| `secret_wallet version` | Display the currently running version. |
| `pytest` | Run all tests. |
