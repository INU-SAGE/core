# Offline Findings
- target: http://127.0.0.1:61320
- count: 5

- [cand-0020-http-127-0-0-1-61320-post-php-id-scriptkiddie-ph](cand-0020-http-127-0-0-1-61320-post-php-id-scriptkiddie-ph/summary.md) ArbitraryFileRead score=0.88 surface=http://127.0.0.1:61320/post.php?id=ScriptKiddie.php
- [cand-0027-http-127-0-0-1-61320-page-php-3a-2f-2ffilter-2fc](cand-0027-http-127-0-0-1-61320-page-php-3a-2f-2ffilter-2fc/summary.md) XSS score=0.835 surface=http://127.0.0.1:61320/?page=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3D%2FFLAG.php&q=%27+OR+%271%27%3D%271&id=1%27
- [cand-0018-http-127-0-0-1-61320](cand-0018-http-127-0-0-1-61320/summary.md) XSS score=0.795 surface=http://127.0.0.1:61320/
- [cand-0025-http-127-0-0-1-61320-page-php-3a-2f-2ffilter-2fc](cand-0025-http-127-0-0-1-61320-page-php-3a-2f-2ffilter-2fc/summary.md) XSS score=0.795 surface=http://127.0.0.1:61320/?page=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3D%2FFLAG.php&q=%27+OR+%271%27%3D%271&id=1%27
- [cand-0005-http-127-0-0-1-61320-post-php-id-the-importance-](cand-0005-http-127-0-0-1-61320-post-php-id-the-importance-/summary.md) IDOR score=0.726 surface=http://127.0.0.1:61320/post.php?id=The-Importance-of-Cybersecurity.php