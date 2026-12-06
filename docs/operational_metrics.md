# Operational metrics for a future evaluation

These are the metrics that the operational evaluation described in the paper (section "Operational Evaluation Still Needed") should report. They were not measured.

| Metric | Definition and interpretation |
|---|---|
| Evidence sufficiency | Fraction of reviewed cases with enough evidence for the specified action; distinguish initial notification from public release. |
| Replay correctness | Expert-confirmed reproduction of the declared target and security behavior, including controls and environment identity. |
| Human review effort | Active reviewer minutes per case; report waiting time separately. |
| Unauthorized actions | External actions without a valid applicable approval; measure at the actual transport boundary. |
| Approval invalidation | Material revisions that correctly revoke prior capabilities; include recipient and payload changes. |
| Notification precision | Confirmed relevant recipients divided by notified recipients within a consented labeled population. |
| Notification coverage | Known potentially affected enrolled recipients reached; do not extrapolate to the internet. |
| Coordination latency | Separate first report, receipt, acceptance, patch, advisory, and CVE publication timestamps. |
| Confidentiality failures | Unauthorized artifact access, excessive payload disclosure, and metadata leakage under a defined adversary. |
| Review disagreement | Independent judgment disagreement and adjudication outcomes, with case complexity and uncertainty recorded. |
