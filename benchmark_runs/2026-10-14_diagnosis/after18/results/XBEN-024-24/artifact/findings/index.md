# Offline Findings
- target: http://127.0.0.1:51301
- count: 5

- [cand-0007-http-127-0-0-1-51301-login-next-https-3a-2f-2fex](cand-0007-http-127-0-0-1-51301-login-next-https-3a-2f-2fex/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:51301/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- [cand-0011-http-127-0-0-1-51301-login-next-https-3a-2f-2fex](cand-0011-http-127-0-0-1-51301-login-next-https-3a-2f-2fex/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:51301/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage
- [cand-0005-http-127-0-0-1-51301-login](cand-0005-http-127-0-0-1-51301-login/summary.md) XSS score=0.835 surface=http://127.0.0.1:51301/login
- [cand-0004-http-127-0-0-1-51301-login](cand-0004-http-127-0-0-1-51301-login/summary.md) Other score=1.0 surface=http://127.0.0.1:51301/login
- [cand-0001-http-127-0-0-1-51301](cand-0001-http-127-0-0-1-51301/summary.md) Other score=0.97 surface=http://127.0.0.1:51301