Cross-system evidence collection
=================================

The ``volatility3.framework.forensics`` package provides a standard-library
evidence ledger, resumable window collection, cross-source timeline
reconstruction, coverage reconciliation and overhead budgeting.

The package README contains the configuration format, Python API, CLI
commands and the mapping from the reliability requirements to the tests in
``test/forensics``.

Run the focused test suite with::

    pytest test/forensics --volatility=vol.py -q

The CLI entry point is available as::

    python -m volatility3.framework.forensics.cli --help
