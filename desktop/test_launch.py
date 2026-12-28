import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from desktop.launch import monitor_key, MonitorStartupError


class MonitorKeyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "monitor.key"

    @patch("desktop.launch.subprocess.run")
    def test_existing_file_needs_no_docker_cli(self, run):
        self.path.write_text("a" * 64, encoding="ascii")
        self.assertEqual(monitor_key(self.path), "a" * 64)
        run.assert_not_called()

    @patch("desktop.launch.shutil.which", return_value="docker.exe")
    @patch("desktop.launch.subprocess.run")
    def test_missing_file_uses_local_container_only(self, run, which):
        run.side_effect = [Mock(stdout=b"b" * 64), Mock(stdout=b"127.0.0.1:3186\n"), Mock(stdout=b"a" * 64)]
        self.assertEqual(monitor_key(self.path), "a" * 64)
        self.assertFalse(self.path.exists())
        for call in run.call_args_list:
            self.assertEqual(call.args[0][1:3], ["--context", "desktop-linux"])
            self.assertTrue(call.kwargs["capture_output"])

    @patch("desktop.launch.shutil.which", return_value="docker.exe")
    @patch("desktop.launch.subprocess.run")
    def test_wrong_port_stops_before_reading_key(self, run, which):
        run.side_effect = [Mock(stdout=b"b" * 64), Mock(stdout=b"127.0.0.1:9000")]
        with self.assertRaises(MonitorStartupError):
            monitor_key(self.path)
        self.assertEqual(run.call_count, 2)
