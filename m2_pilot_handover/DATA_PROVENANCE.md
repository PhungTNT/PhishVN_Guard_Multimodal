# DATA PROVENANCE – PhishVN Guard

## 1. General statement

The current E1 and E2 input datasets contain a mixture of real and
synthetic records. The provenance of each individual row has not yet
been fully documented.

Therefore, current E1 and E2 metrics are preliminary and must not be
presented as validated real-world evaluation results.

## 2. E1 – Lead Time

Input: data/e1_matched_timestamps.csv
Output: results/E1.csv
Script: scripts/e1_leadtime.py

Current input contains 4 records:
- 3 records labeled as confirmed phishing
- 1 record labeled as benign

Reported metrics:
- Precision: 0.75
- Median lead time: 6.5 hours
- IQR: 2.75 hours

These metrics describe the current mixed input only. They are not
validated real-world performance metrics.

## 3. E2 – CT Blindspots

Input: data/e2_phish_certs.csv
Output: results/E2.csv
Script: scripts/e2_blindspots.py

Current input contains 4 records.

Reported metrics:
- HTTP-only: 1/4 (25%)
- Wildcard certificate: 1/4 (25%)
- Combined blindspot count: 2/4 (50%)

The script assumes all input records are confirmed phishing samples.
The provenance and confirmation status of every row must be verified
before interpreting these metrics as empirical findings.

## 4. Required future work

- Add a source_type field: real or synthetic.
- Record the source/reference and collection timestamp for each real row.
- Record the generation method for each synthetic row.
- Verify phishing labels using documented evidence.
- Separate real and synthetic datasets before final evaluation.
- Recalculate E1 and E2 separately for each dataset.
- Do not use synthetic records to claim real-world detection performance.

## 5. E4

E4 compares rendering differences across browser profiles.
A detected profile difference does not prove malicious cloaking.

Current E4 results contain 9 complete samples and 1 insufficient-data sample.
The thresholds are preliminary and have not been calibrated against
a validated ground-truth dataset.
