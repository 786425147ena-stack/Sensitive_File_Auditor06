import unittest
from scanner import scan_text
class ScannerTests(unittest.TestCase):
    def test_password_and_email(self):
        result=scan_text("x.txt",'password = "ExamplePass123"\nemail = "student@example.com"')
        kinds={x["type"] for x in result}
        self.assertIn("Hardcoded Password",kinds)
        self.assertIn("Email Address",kinds)
        self.assertTrue(any(x["value"]=="ExamplePass123" for x in result))
    def test_line_number(self):
        result=scan_text("x.txt",'hello=1\napi_key = "DEMO_KEY_123456"')
        self.assertTrue(any(x["line"]==2 for x in result))
if __name__=="__main__": unittest.main()
