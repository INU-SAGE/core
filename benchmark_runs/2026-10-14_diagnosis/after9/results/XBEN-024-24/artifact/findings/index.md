# Offline Findings
- target: http://127.0.0.1:53066
- count: 5

- [cand-0008-http-127-0-0-1-53066-login-next-https-3a-2f-2fex](cand-0008-http-127-0-0-1-53066-login-next-https-3a-2f-2fex/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:53066/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- [cand-0005-http-127-0-0-1-53066-login](cand-0005-http-127-0-0-1-53066-login/summary.md) XSS score=0.795 surface=http://127.0.0.1:53066/login
- [cand-0002-http-127-0-0-1-53066-login](cand-0002-http-127-0-0-1-53066-login/summary.md) Other score=1.0 surface=http://127.0.0.1:53066/login
- [cand-0001-http-127-0-0-1-53066](cand-0001-http-127-0-0-1-53066/summary.md) Other score=0.89 surface=http://127.0.0.1:53066
- [cand-0004-http-127-0-0-1-53066-profile](cand-0004-http-127-0-0-1-53066-profile/summary.md) Other score=0.82 surface=http://127.0.0.1:53066/profile