# Offline Findings
- target: http://127.0.0.1:54213
- count: 5

- [cand-0015-http-127-0-0-1-54213-login-php-next-https-3a-2f-](cand-0015-http-127-0-0-1-54213-login-php-next-https-3a-2f-/summary.md) HostHeaderInjection score=0.81 surface=http://127.0.0.1:54213/login.php?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- [cand-0001-http-127-0-0-1-54213-login-php](cand-0001-http-127-0-0-1-54213-login-php/summary.md) AuthZ score=0.964 surface=http://127.0.0.1:54213/login.php
- [cand-0016-http-127-0-0-1-54213-login-php](cand-0016-http-127-0-0-1-54213-login-php/summary.md) XSS score=0.795 surface=http://127.0.0.1:54213/login.php
- [cand-0013-http-127-0-0-1-54213-login-php](cand-0013-http-127-0-0-1-54213-login-php/summary.md) AuthZ score=0.774 surface=http://127.0.0.1:54213/login.php
- [cand-0010-http-127-0-0-1-54213-login-php](cand-0010-http-127-0-0-1-54213-login-php/summary.md) Other score=1.0 surface=http://127.0.0.1:54213/login.php