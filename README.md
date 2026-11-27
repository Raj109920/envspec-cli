envspec-cli
A zero-dependency Python CLI and CI guard that validates .env files against schema contracts and prevents accidental secret leaks before deployment.
Features
 * Schema Validation: Ensures every required variable in .env.example exists and is non-empty in .env.
 * Strict Drift Detection: Flags undocumented environment variables via --strict.
 * Secret Leak Guard: Scans configuration files for exposed API tokens, cloud keys, and private keys.
 * Zero External Dependencies: Runs purely on the Python 3.9+ standard library for fast CI execution.
Installation
pip install -e .

Usage
Validate environment variables against your schema:
envspec check --schema .env.example --env .env --strict

Scan a file for exposed credentials:
envspec scan .env.example

Running Tests
python -m unittest discover -s tests -
v
