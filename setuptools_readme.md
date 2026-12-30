# Building and Testing with Setuptools

Use the virtual environment to build and test the project:

```bash
source .venv/bin/activate
hash -r
python -m build
which secret_wallet
secret_wallet version
pytest
pytest -m 'not slow'
pytest -m 'integration'
pytest -m 'not slow and not integration'
pip install -e .
```

## Command Reference

| Command | Description |
| --- | --- |
| `source .venv/bin/activate` | Activate the Python virtual environment. |
| `python -m build` | Invoke `setup.py` (`setuptools`) and build the distribution packages. |
| `which secret_wallet` | Verify that `secret_wallet` points to the executable inside `.venv` (useful for testing). |
| `secret_wallet version` | Display the currently running version. |
| `pytest` | Run all tests. |
| `pytest -m 'not slow'` | Run all tests except slow tests. |
| `pytest -m 'integration'` | Run all integration tests. |
| `pytest -m 'not slow and not integration'` | Run all tests except slow and integration tests. |
| `hash -r` | Clear the cache of where the shell finds executables |
| `pip install -e .` | Install the project in editable mode |
