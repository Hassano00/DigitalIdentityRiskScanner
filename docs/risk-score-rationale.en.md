# Risk score methodology

> English version of [`risk-score-rationale.md`](risk-score-rationale.md) (Arabic). Keep the two in sync.

The score runs from 0 to 100. It is a **heuristic estimate**: it adds up the points for the factors found, then caps the total at 100. The weights were chosen by engineering judgement and have not been calibrated statistically against real incidents.

## Ordering principle

The faster, larger and harder to repair the damage, the higher the weight.

| Factor | Points | Rationale |
|---|---|---|
| Passwords | 40 | Allow direct access to accounts |
| Financial data | 30 | Direct financial loss |
| Government IDs | 25 | Impersonation, and hard to change |
| Security questions | 20 | Used to recover accounts |
| Date of birth | 15 | Helps impersonation and never changes |
| Email / phone | 10 each | Phishing and scam messages |
| Usernames | 5 | Linking accounts to each other |
| Number of breaches | 10 per breach, capped at 30 | Repeated exposure raises the likelihood without outweighing the type of data |
| Public accounts (username search) | 2 per platform, capped at 12 | Public exposure, not a breach |
| Password reuse | 8 or 15 | One leak opens several accounts |
| Two-step verification | SMS: 7, not enabled: 15 | SMS is weaker than an authenticator app but better than nothing |
| Infostealer malware logs | 25 | Suggest an infected device and stolen login credentials |
| Public pastes | 5 | Weaker sign of spread |
| Photos and public exposure | 3 per item; Gravatar photo: 3 | Information that helps an attacker |
| Missing SPF or DMARC | 5 | Makes it easier to spoof the email domain |

## Levels

Low: below 30. Moderate: 30 to 59. High: 60 and above. If the data types of one of the breaches are unknown, "Incomplete assessment" is shown.

The thresholds are a practical split: an exposed password in a single breach (40 + 10) falls in Moderate, and any additional serious factor raises it to High.

## Limitations and future work

The score does not measure the likelihood of an attack, the factors are summed as if they were independent, and the public search can return false results. Suggested improvement: calibrate the weights with an expert survey (for example the AHP method) or with incident data.

For citation in a report: NIST SP 800-63B discusses the weakness of SMS-based verification. Check the original text before quoting it.
