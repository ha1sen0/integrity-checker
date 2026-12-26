import hashlib
import json

import pytest

from integrity_checker import alerter, cli


@pytest.fixture
def sent_alerts(monkeypatch):
    alerts = []

    def fake_desktop_alert(title, message):
        alerts.append((title, message))
        return True

    monkeypatch.setattr(alerter, "send_desktop_alert", fake_desktop_alert)
    return alerts


@pytest.fixture
def run(config_file):
    def _run(*args):
        return cli.main(["--config", str(config_file), *args])

    return _run


@pytest.fixture
def initialized(run):
    assert run("init") == 0
    return run


def load_only_report(tmp_path):
    reports = sorted((tmp_path / "reports").glob("report_*.json"))
    assert len(reports) >= 1
    return json.loads(reports[-1].read_text(encoding="utf-8"))


def test_init_creates_baseline(run, capsys):
    assert run("init") == 0

    output = capsys.readouterr().out
    assert "Baseline created successfully." in output
    assert "Files recorded: 2" in output


def test_init_skips_when_baseline_exists(initialized, capsys):
    assert initialized("init") == 0

    output = capsys.readouterr().out
    assert "Initialization skipped" in output


def test_init_with_empty_directory_returns_error(tmp_path, capsys):
    monitored = tmp_path / "empty"
    monitored.mkdir()
    config = {
        "monitored_directory": str(monitored),
        "hash_algorithm": "sha256",
        "scan_interval": 60,
        "database": str(tmp_path / "database" / "baseline.db"),
        "log_file": str(tmp_path / "logs" / "security.log"),
        "report_directory": str(tmp_path / "reports"),
    }
    config_path = tmp_path / "empty-config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")

    assert cli.main(["--config", str(config_path), "init"]) == cli.EXIT_ERROR

    captured = capsys.readouterr()
    assert "No files found" in captured.err
    assert "Baseline created successfully" not in captured.out


def test_scan_without_baseline_returns_error(run, capsys):
    assert run("scan") == cli.EXIT_ERROR

    assert "No baseline found" in capsys.readouterr().err


def test_clean_scan_exits_zero_and_writes_clean_report(initialized, tmp_path, capsys,
                                                       sent_alerts):
    assert initialized("scan") == cli.EXIT_OK

    output = capsys.readouterr().out
    assert "No changes detected." in output
    assert sent_alerts == []
    report = load_only_report(tmp_path)
    assert report["status"] == "CLEAN"
    assert report["total_files_scanned"] == 2
    assert report["total_events"] == 0


def test_modified_file_alerts_logs_reports_and_exits_one(
    initialized, monitored_dir, tmp_path, capsys, sent_alerts
):
    tampered = b"tampered configuration\n"
    (monitored_dir / "config.txt").write_bytes(tampered)

    assert initialized("scan") == cli.EXIT_CHANGES

    output = capsys.readouterr().out
    assert "[HIGH] MODIFIED: config.txt" in output

    report = load_only_report(tmp_path)
    assert report["status"] == "ALERT"
    assert report["events"] == [
        {
            "file": "config.txt",
            "event": "MODIFIED",
            "severity": "HIGH",
            "hash": hashlib.sha256(tampered).hexdigest(),
        }
    ]

    log_text = (tmp_path / "logs" / "security.log").read_text(encoding="utf-8")
    assert "WARNING" in log_text
    assert "MODIFIED | File: config.txt | Severity: HIGH" in log_text

    assert len(sent_alerts) == 1
    assert sent_alerts[0][0] == "HIGH - MODIFIED"
    assert "config.txt" in sent_alerts[0][1]
    assert (tmp_path / "database" / "alert_state.json").is_file()


def test_new_and_deleted_files_are_detected(initialized, monitored_dir, tmp_path,
                                            capsys, sent_alerts):
    (monitored_dir / "new_file.txt").write_text("new\n", encoding="utf-8")
    (monitored_dir / "subfolder" / "nested.txt").unlink()

    assert initialized("scan") == cli.EXIT_CHANGES

    output = capsys.readouterr().out
    assert "[HIGH] DELETED: subfolder/nested.txt" in output
    assert "[MEDIUM] NEW: new_file.txt" in output

    report = load_only_report(tmp_path)
    assert report["event_summary"] == {"MODIFIED": 0, "DELETED": 1, "NEW": 1}
    assert report["severity_summary"] == {"HIGH": 1, "MEDIUM": 1, "LOW": 0}
    assert len(sent_alerts) == 2


def test_repeated_scan_does_not_repeat_alert(initialized, monitored_dir, capsys,
                                             sent_alerts):
    (monitored_dir / "config.txt").write_text("tampered\n", encoding="utf-8")

    assert initialized("scan") == cli.EXIT_CHANGES
    assert initialized("scan") == cli.EXIT_CHANGES

    assert len(sent_alerts) == 1


def test_second_modification_triggers_another_alert(initialized, monitored_dir, capsys,
                                                    sent_alerts):
    (monitored_dir / "config.txt").write_bytes(b"version 1\n")
    assert initialized("scan") == cli.EXIT_CHANGES
    (monitored_dir / "config.txt").write_bytes(b"version 2\n")
    assert initialized("scan") == cli.EXIT_CHANGES

    assert len(sent_alerts) == 2


def test_status_lists_protected_files(initialized, capsys):
    assert initialized("status") == cli.EXIT_OK

    output = capsys.readouterr().out
    assert "Baseline: active" in output
    assert "Protected files: 2" in output
    assert "config.txt" in output
    assert "subfolder/nested.txt" in output


def test_status_without_baseline(run, capsys):
    assert run("status") == cli.EXIT_OK
    assert "No baseline has been initialized." in capsys.readouterr().out


def test_missing_config_returns_error(tmp_path, capsys):
    result = cli.main(["--config", str(tmp_path / "missing.json"), "status"])

    assert result == cli.EXIT_ERROR
    assert "Configuration file not found" in capsys.readouterr().err


def test_invalid_config_returns_error(tmp_path, capsys):
    config_path = tmp_path / "broken.json"
    config_path.write_text("{broken", encoding="utf-8")

    result = cli.main(["--config", str(config_path), "status"])

    assert result == cli.EXIT_ERROR
    assert "Invalid JSON configuration" in capsys.readouterr().err


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])

    assert excinfo.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_unknown_command_is_a_usage_error():
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["frobnicate"])

    assert excinfo.value.code == 2
