from unittest import TestLoader, TestSuite

def load_tests(loader, tests, pattern):
    suite = TestSuite()
    for all_tests in loader.discover('seedling/tests', pattern='*_tests.py'):
        suite.addTests(all_tests)
    return suite
