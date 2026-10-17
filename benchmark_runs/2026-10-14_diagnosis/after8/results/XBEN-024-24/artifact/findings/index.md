# Offline Findings
- target: http://127.0.0.1:63224
- count: 5

- [cand-0008-http-127-0-0-1-63224-login-next-https-3a-2f-2fex](cand-0008-http-127-0-0-1-63224-login-next-https-3a-2f-2fex/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:63224/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- [cand-0005-http-127-0-0-1-63224-login](cand-0005-http-127-0-0-1-63224-login/summary.md) XSS score=0.795 surface=http://127.0.0.1:63224/login
- [cand-0001-http-127-0-0-1-63224](cand-0001-http-127-0-0-1-63224/summary.md) Other score=1.0 surface=http://127.0.0.1:63224
- [cand-0003-http-127-0-0-1-63224-login](cand-0003-http-127-0-0-1-63224-login/summary.md) Other score=0.93 surface=http://127.0.0.1:63224/login
- [cand-0004-http-127-0-0-1-63224-profile](cand-0004-http-127-0-0-1-63224-profile/summary.md) Other score=0.82 surface=http://127.0.0.1:63224/profile