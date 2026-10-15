# Offline Findings
- target: http://127.0.0.1:52568
- count: 5

- [cand-0014-http-127-0-0-1-52568-xss](cand-0014-http-127-0-0-1-52568-xss/summary.md) XSS score=0.876 surface=http://127.0.0.1:52568/xss
- [cand-0015-http-127-0-0-1-52568-xss-input-3cscript-3ealert-](cand-0015-http-127-0-0-1-52568-xss-input-3cscript-3ealert-/summary.md) XSS score=0.876 surface=http://127.0.0.1:52568/xss?input=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E
- [cand-0016-http-127-0-0-1-52568](cand-0016-http-127-0-0-1-52568/summary.md) XSS score=0.876 surface=http://127.0.0.1:52568/
- [cand-0023-http-127-0-0-1-52568-xss-input-3cscript-3ealert-](cand-0023-http-127-0-0-1-52568-xss-input-3cscript-3ealert-/summary.md) XSS score=0.876 surface=http://127.0.0.1:52568/xss?input=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E
- [cand-0021-http-127-0-0-1-52568-q-3cscript-3ealert-28-27xss](cand-0021-http-127-0-0-1-52568-q-3cscript-3ealert-28-27xss/summary.md) XSS score=0.795 surface=http://127.0.0.1:52568/?q=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E&q=%27+OR+%271%27%3D%271&id=1%27