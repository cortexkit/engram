"""The command bridge must fail closed when Cargo did not run its named guard."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("mutation_test", Path(__file__).with_name("mutation-test.py"))
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class ExecutionCountTests(unittest.TestCase):
    def test_green_test_executed(self):
        output = "test guard::keeps_data ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
        self.assertEqual(bridge.executed_count(output, "guard::keeps_data"), 1)

    def test_red_test_executed(self):
        output = "test guard::keeps_data ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;\n"
        self.assertEqual(bridge.executed_count(output, "guard::keeps_data"), 1)

    def test_renamed_test_is_not_a_pass(self):
        output = "test guard::renamed ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
        self.assertEqual(bridge.executed_count(output, "guard::keeps_data"), 0, "a different test cannot prove the guard executed")

    def test_ignored_test_did_not_execute(self):
        output = "test guard::keeps_data ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored;\n"
        self.assertEqual(bridge.executed_count(output, "guard::keeps_data"), 0)

    def test_empty_selection_did_not_execute(self):
        output = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n"
        self.assertEqual(bridge.executed_count(output, "guard::keeps_data"), 0)

    def test_build_failure_is_not_a_catch(self):
        self.assertEqual(bridge.executed_count("error: cannot compile guard::keeps_data", "guard::keeps_data"), 0)

    def test_inconsistent_summary_is_not_execution(self):
        output = "test guard::keeps_data ... FAILED\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
        self.assertEqual(bridge.executed_count(output, "guard::keeps_data"), 0)

    def test_signal_death_without_summary_is_not_a_catch(self):
        self.assertEqual(bridge.executed_count("test guard::keeps_data ... FAILED\nprocess didn't exit successfully (signal: 6)", "guard::keeps_data"), 0)


if __name__ == "__main__":
    unittest.main()
