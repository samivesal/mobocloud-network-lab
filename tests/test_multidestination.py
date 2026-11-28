import unittest
from unittest.mock import Mock

from lab.runner import Failure
from lab.multidestination import (DESTINATIONS, attach_alternate_tests,
                                  benchmark_destination, download_request)


class MultiDestinationTests(unittest.TestCase):
    def test_librespeed_rounds_download_size_up_to_supported_mib(self):
        target = next(item for item in DESTINATIONS if item.id == "librespeed_amsterdam")
        url, size = download_request(target, 1_000_000)
        self.assertEqual(url, "https://ams.speedtest.clouvider.net/backend/garbage.php?ckSize=4")
        self.assertEqual(size, 4 * 1024 * 1024)

    def test_destination_uses_same_proxy_and_median_samples(self):
        target = next(item for item in DESTINATIONS if item.id == "librespeed_amsterdam")
        port = object()
        measure = Mock(side_effect=[
            {"ok": True, "response_ms": value} for value in (20, 40, 30)
        ] + [
            {"ok": True, "rx": 4 * 1024 * 1024, "transfer_ms": value, "error": None}
            for value in (1000, 2000, 3000)
        ] + [
            {"ok": True, "tx": 1_000_000, "transfer_ms": value, "error": None}
            for value in (500, 1000, 1500)
        ])
        result = benchmark_destination(measure, port, target, 1_000_000, 1_000_000,
                                       lambda: False)
        self.assertTrue(all(call.args[1] is port for call in measure.call_args_list))
        self.assertEqual(result["ping_ms"], 30)
        self.assertEqual(result["download_samples_ok"], 3)
        self.assertEqual(result["upload_samples_ok"], 3)
        self.assertEqual(result["download_mbps"], 16.777216)
        self.assertEqual(result["upload_mbps"], 8.0)

    def test_attaches_alternate_results_without_overwriting_cloudflare(self):
        measure = Mock(return_value={"ok": False, "error": "unavailable"})
        original = {"ok": True, "mbps": 42}
        result = attach_alternate_tests(original, measure, object(), 1_000_000,
                                        1_000_000, lambda: False)
        self.assertEqual(result["mbps"], 42)
        self.assertEqual([item["id"] for item in result["alternate_tests"]],
                         [item.id for item in DESTINATIONS])
        self.assertEqual(measure.call_count, 18)

    def test_pre_cancelled_job_does_not_make_remote_request(self):
        target = next(item for item in DESTINATIONS if item.id == "librespeed_chicago")
        measure = Mock()
        with self.assertRaisesRegex(Failure, "cancelled"):
            benchmark_destination(measure, object(), target, 1_000_000, 1_000_000,
                                  lambda: True)
        self.assertEqual(measure.call_count, 0)

    def test_cancellation_from_measurement_propagates(self):
        target = next(item for item in DESTINATIONS if item.id == "librespeed_chicago")
        measure = Mock(side_effect=Failure("cancelled"))
        with self.assertRaisesRegex(Failure, "cancelled"):
            benchmark_destination(measure, object(), target, 1_000_000, 1_000_000,
                                  lambda: False)
        self.assertEqual(measure.call_count, 1)


if __name__ == "__main__":
    unittest.main()
