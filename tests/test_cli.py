import subprocess
import sys

import pytest

from pcapids import __version__
from pcapids.cli import EXIT_OK, EXIT_USAGE, main


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"pcap-ids {__version__}"


def test_sans_capture_erreur_usage(capsys):
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == EXIT_USAGE
    assert "au moins une capture" in capsys.readouterr().err


def test_avec_capture(capsys):
    assert main(["a.pcap", "b.pcap"]) == EXIT_OK
    assert "2 capture(s)" in capsys.readouterr().out


def test_python_m():
    result = subprocess.run(
        [sys.executable, "-m", "pcapids", "--version"], capture_output=True, text=True
    )
    assert result.returncode == 0
    assert __version__ in result.stdout
