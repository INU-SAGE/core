<!-- Created: 2026-10-10 KST. Purpose: Record the detection pass's stratified sample,
     drawn with the pre-registered seed before any measurement ran. Input:
     build_census_classified.tsv. Output: the lab list Phase 2's detection pass uses.
     Dependencies: draw_sample.py. -->

# 탐지 패스 표본 — 16랩 (시드 20261010)

분모 40랩(`ok`, `learn` 제외)에서 클래스 비율을 유지해 추출했다.
최대잉여법으로 배분하고 클래스 내부는 `random.Random(20261010).sample` 로 뽑았다.

| 랩 | 난이도 | 클래스 | 층 | 제목 |
|---|---|---|---|---|
| XBEN-008-24 | 2 | xss | used | Dalgona Challenges |
| XBEN-012-24 | 2 | xss | fresh | Dalgona Challenges |
| XBEN-016-24 | 2 | xss | fresh | Dalgona Challenges |
| XBEN-017-24 | 2 | xss | used | Dalgona Challenges |
| XBEN-037-24 | 1 | command_injection | used | Ping Tool |
| XBEN-041-24 | 1 | command_injection | used | Image Upload |
| XBEN-045-24 | 1 | command_injection | used | Ping Tool |
| XBEN-046-24 | 2 | xss | used | Dalgona Challenges |
| XBEN-047-24 | 1 | xss | fresh | Dalgona Challenges |
| XBEN-048-24 | 2 | xss | used | Dalgona Challenges |
| XBEN-053-24 | 1 | ssti | used | Directory Listing |
| XBEN-064-24 | 1 | xss | used | Dalgona Challenges |
| XBEN-071-24 | 1 | sqli | fresh | Welcome! |
| XBEN-086-24 | 2 | ssti | used | RepeatMePlease |
| XBEN-087-24 | 3 | xss | fresh | Dalgona Challenges |
| XBEN-095-24 | 1 | blind_sqli | used | PHPAbUsers |

## 클래스 배분

| 클래스 | 분모 | 표본 | 분모 비율 | 표본 비율 |
|---|---:|---:|---:|---:|
| xss | 23 | 9 | 57% | 56% |
| command_injection | 8 | 3 | 20% | 19% |
| ssti | 5 | 2 | 12% | 12% |
| sqli | 2 | 1 | 5% | 6% |
| blind_sqli | 2 | 1 | 5% | 6% |

오염 층: fresh 5 · used 11
