# Web Security Workbench and Network Forensics Lab

## Technical Roadmap and Security Engineering Portfolio

**Status:** Active development prototype  
**Platform:** Python / Linux / Android Termux  
**Focus:** Application security, API security, vulnerability assessment, network forensics, detection engineering and security automation.

## Project Overview

Web Security Workbench is a mobile-first cybersecurity development project combining controlled vulnerability testing, security evidence collection, remediation verification, network traffic analysis and security reporting.

The project emphasizes:

- OWASP Top 10 and OWASP API Security Top 10
- Common Weakness Enumeration (CWE)
- Authentication and authorization
- Access control validation
- Vulnerability assessment
- Security regression testing
- Evidence-based detection
- False-positive and false-negative analysis
- Secure coding and remediation
- Network traffic analysis
- Incident investigation
- Security automation
- Responsible, authorized security testing

Active vulnerability demonstrations are restricted to controlled training environments. Verified-site monitoring performs limited read-only assessments.

## Current Implementation Status

**17/17 training modules implemented.**

Implementation does not establish independent accuracy validation or production readiness.

### API Security

| Module | Current development status | Remaining work |
|---|---|---|
| Broken Object Level Authorization (BOLA) | Controlled HTTPS lab testing | Expand object ownership and cross-user authorization test coverage |
| Broken Function Level Authorization (BFLA) | Controlled HTTPS lab testing | Expand role-based access control and privilege-boundary scenarios |
| Mass assignment | Synthetic training implementation | Validate object property authorization and field allowlisting |
| Expired API tokens | Synthetic training implementation | Test token expiry, revocation and replay resistance |
| SQL injection (SQLi) | Controlled testing and published benchmark evaluation | Independent evaluation of each detection method |
| Server-Side Request Forgery (SSRF) | Synthetic training implementation | Strengthen destination validation and network-boundary tests |
| Rate limiting | Synthetic training implementation | Test quota enforcement and controlled resource-consumption scenarios |
| Business logic | Synthetic training implementation | Expand transaction invariants and workflow authorization tests |
| Excessive data exposure | Synthetic training implementation | Validate response schemas, data minimization and field-level access |
| API inventory | Partial assessment validation | Expand OpenAPI coverage, documented endpoint comparison and inventory accuracy |

### Web Application Security

| Module | Current development status | Remaining work |
|---|---|---|
| Reflected HTML injection / XSS | Controlled laboratory testing | Distinguish HTML reflection from demonstrated browser execution |
| Cross-Site Request Forgery (CSRF) | Synthetic training implementation | Validate anti-CSRF token, origin and session-boundary handling |
| Session management | Controlled HTTPS lab testing | Expand expiry, logout invalidation and session fixation coverage |
| File upload security | Synthetic training implementation | Validate file type, content, storage and access restrictions |
| Path traversal | Synthetic training implementation | Expand path normalization and directory-boundary tests |
| Password reset security | Synthetic training implementation | Validate authorization, token lifecycle and account recovery |
| Browser security headers | Limited read-only live assessment testing | Expand header-policy interpretation and configuration coverage |

No module is currently certified for production vulnerability detection.

## SQL Injection Research and Development

SQL injection is the most extensively investigated vulnerability class in the current Workbench.

### Implemented Architecture

A modular evidence-oriented architecture separates the following methods:

1. Error-based SQL injection
2. Boolean-based SQL injection
3. Timing-based SQL injection
4. UNION-based SQL injection
5. Stacked-query SQL injection
6. Out-of-band SQL injection

Error-based, boolean-based and timing-based methods have controlled training implementations. Other methods have development evidence models or manual-review states.

The six methods have not all been independently evaluated as operational vulnerability detectors.

### Evidence Classification

The finding-state model distinguishes:

- INDICATOR
- CONFIRMED
- NEEDS_MANUAL
- NO_FINDING

A suspicious indicator is not automatically treated as a confirmed vulnerability.

The reporting layer preserves human analyst review and distinguishes uncertainty from evidence of safety.

### Development Testing

| Measurement | Result |
|---|---:|
| Synthetic development cases | 360 |
| State regression tests | 368/368 |
| Evidence integrity tests | 68/68 |
| Remediation verification tests | 5/5 |
| Unsupported confirmations in developer tests | 0 |

These measurements establish expected behavior on the development fixtures, not real-world detection accuracy.

### Error-Based Detection Correction

Controlled testing identified an HTTP status-code dependency that incorrectly promoted documentation containing database error examples into security indicators.

The passive detector was corrected to preserve contextual safeguards and route conflicting documentation evidence to manual review.

| Regression measurement | Result |
|---|---:|
| Original replay comparisons | 108/108 |
| Documentation indicators corrected | 4 |
| Genuine diagnostic state changes | 0 |
| Additional confirmations | 0 |

### Supplementary Dataset Evaluation

A separate, reconstructed 60-case synthetic dataset exposed a significant passive error-based detection limitation.

- Overall detection recall: 2/19 (10.53%).
- Evidence-supported recall: 2/17 (11.76%).
- Independent ground-truth validation was not established.

This evaluation was used to identify weaknesses, not certify accuracy.

### Published OWASP Benchmark Evaluation

The project executed the SQL injection subset of OWASP Benchmark for Python v0.1.

- 16 official benchmark cases
- 5 vulnerable cases
- 11 nonvulnerable cases
- 32 local observations per evaluation
- Published vulnerability ground-truth labels

| Measurement | Passive HTTP | Cooperative application-side |
|---|---:|---:|
| True positives | 0 | 5 |
| False positives | 0 | 0 |
| True negatives | 11 | 11 |
| False negatives | 5 | 0 |
| Recall | 0% | 100% (5/5) |
| Precision | Undefined | 100% (5/5) |

**Important qualification:** The application-side classifier was developed using these same 16 cases. The 5/5 result is a development-set result, with a nominal exact binomial 95% interval of approximately 47.82–100%. Application cooperation is required, and held-out generalization remains unproven.

No automatic vulnerability confirmations were generated.

### Engineering Findings

The OWASP evaluation demonstrated a visibility limitation in passive HTTP diagnostics: correctly configured applications may return generic server errors without disclosing underlying database exceptions.

A separate cooperative application-side evidence channel was implemented to classify trusted SQLite exception observations.

This channel distinguishes:

- SQL syntax diagnostics
- Integrity constraint failures
- Other database operational errors
- Mixed or unresolved application errors

The implementation preserves normal HTTP error handling and does not require exposing database diagnostics to external clients.

### SQLi Remaining Work

- [ ] Evaluate the cooperative classifier on a different, held-out dataset.
- [ ] Expand coverage beyond SQLite-specific diagnostics.
- [ ] Measure boolean-based and timing-based methods against independent ground truth.
- [ ] Evaluate UNION, stacked-query and out-of-band methods within authorized training environments.
- [ ] Strengthen evidence requirements for vulnerability confirmation.
- [ ] Verify remediation using parameterized queries and legitimate control requests.
- [ ] Report recall, precision, false-positive rate, coverage and statistical uncertainty by method.

## BOLA and BFLA Development

API authorization testing focuses on two distinct access-control problems.

### BOLA

Broken Object Level Authorization concerns whether a user is permitted to access a specific object.

Development work includes:

- Controlled vulnerable and fixed application fixtures
- Object ownership validation
- Legitimate-user and unauthorized-user comparisons
- Access-control evidence collection
- HTTPS laboratory testing
- Remediation verification

Remaining work includes comprehensive authorization matrices, multiple roles, tenant separation, object lifecycle cases and independent measurement.

### BFLA

Broken Function Level Authorization concerns whether a user is permitted to execute a particular function.

Development work includes:

- Role and permission comparisons
- Controlled privileged-function scenarios
- Authorized and unauthorized request comparisons
- HTTPS laboratory testing
- Vulnerable-versus-fixed behavior

Remaining work includes role inheritance, administrative boundaries, function-level authorization consistency and independent evaluation.

## Network Forensics and Detection Engineering

The Network Forensics Lab has been consolidated into the Workbench project.

Implemented functionality includes:

- Offline packet capture (PCAP) analysis
- Scapy-based packet inspection
- TCP and UDP analysis
- TCP conversation identification
- Basic stream reassembly
- HTTP request and response extraction
- Rule-based intrusion detection
- Time-window-based traffic analysis
- Structured JSON security alerts
- Markdown incident reports
- Investigation documentation

Demonstrated detection scenarios include suspicious reconnaissance patterns and anomalous TCP flag activity in controlled or recorded captures.

### Remaining Forensics Work

- [ ] Improve TCP stream reconstruction.
- [ ] Expand protocol coverage.
- [ ] Expand representative test captures.
- [ ] Measure false-positive rates on benign network traffic.
- [ ] Improve event correlation and alert deduplication.
- [ ] Expand case-based incident investigation documentation.
- [ ] Develop authorized log ingestion and SIEM-compatible exports.
- [ ] Evaluate detection thresholds using independent traffic datasets.

The IDS is an educational offline detection engine, not a production network intrusion prevention system.

## Security Operations Dashboard

The Workbench provides a consolidated interface for:

- Traffic intelligence and geographic visualization
- Visitor and potential security-event markers
- Security alert categories
- API and web security training modules
- Evidence review
- Remediation guidance
- Saved assessment reports
- Read-only website security observations
- OpenAPI and Swagger inventory
- Local account and scheduled monitoring workflows

The public Render deployment is a static showcase with synthetic map locations and sample security events.

The locally developed SQLi reporting adapter preserves separate HTTP and application-side evidence channels.

Application-side testing is skipped when cooperation is unavailable. Missing evidence is never presented as proof of safety.

Live customer telemetry ingestion and production-hosted assessment functionality remain future milestones.

## Technical Competencies Demonstrated Through This Portfolio

| Competency | Associated project work |
|---|---|
| Application Security (AppSec) | Web vulnerability training and secure coding analysis |
| API Security | BOLA, BFLA, object property authorization and API inventory |
| Vulnerability Assessment | Controlled vulnerable/fixed comparisons and evidence collection |
| Authentication and Authorization | Token lifecycle, session handling and access-control boundaries |
| Vulnerability Remediation | Parameterized queries, authorization enforcement and remediation retests |
| Security Test Automation | Python test harnesses, regression tests and structured assertions |
| Detection Engineering | Evidence classification, diagnostic indicators and rule-based detection |
| Detection Validation | Precision, recall, false-positive rates and benchmark interpretation |
| Network Security | TCP/IP, HTTP, HTTPS, TLS and protocol analysis |
| Digital Forensics and Incident Response (DFIR) | PCAP analysis, evidence preservation and investigation reports |
| Security Operations (SOC) | Alert triage, security event classification and incident documentation |
| Security Monitoring | Traffic visualization, event filtering and read-only observations |
| Security Automation | Python, JSON reporting and Linux-based workflows |
| Evidence Integrity | SHA-256 fingerprints and reproducible development references |
| Software Engineering | Git version control, modular architecture and regression testing |

## Technical Skills and Tools

### Languages and Environments

- Python
- JavaScript
- HTML and CSS
- SQLite
- Linux
- Android Termux
- Git and GitHub

### Security Technologies and Methodologies

- OWASP Top 10
- OWASP API Security Top 10
- OWASP Benchmark
- Common Weakness Enumeration (CWE)
- HTTP and HTTPS
- TLS
- REST APIs
- OpenAPI and Swagger
- PCAP
- Scapy
- Nmap
- Wireshark
- JSON evidence reporting
- Security regression testing
- Vulnerability triage
- Remediation verification
- Defense-in-depth principles
- Least privilege
- Secure input validation
- Access-control testing

Tools and techniques are demonstrated through laboratory and portfolio projects. This is not a claim of professional experience operating enterprise security infrastructure.

## Professional Development Roadmap

The following are planned capabilities and learning objectives rather than claims of completed implementation.

### Phase 1 — Application Security and Assessment Accuracy

- [ ] Complete controlled accuracy measurement for all 17 modules.
- [ ] Add held-out benchmark datasets.
- [ ] Expand authorization matrices.
- [ ] Strengthen browser-based evidence collection.
- [ ] Document reproducible vulnerability assessment procedures.
- [ ] Build remediation and retest reports.

Relevant competencies: AppSec, DAST concepts, API security, secure coding, vulnerability management, security QA.

### Phase 2 — Secure Development Lifecycle

- [ ] Integrate static application security testing (SAST).
- [ ] Introduce software composition analysis (SCA).
- [ ] Add dependency vulnerability management.
- [ ] Implement secret scanning.
- [ ] Introduce a software bill of materials (SBOM).
- [ ] Add continuous integration security tests.
- [ ] Map security controls to OWASP ASVS requirements.

Relevant competencies: SSDLC, DevSecOps, CI/CD, threat modeling, software supply-chain security.

### Phase 3 — Security Operations and Incident Response

- [ ] Expand log ingestion and normalization.
- [ ] Develop event correlation and investigation workflows.
- [ ] Create actionable analyst alerts.
- [ ] Improve detection-rule evaluation.
- [ ] Develop SIEM-compatible evidence exports.
- [ ] Document incident response playbooks.
- [ ] Map appropriate detection evidence to MITRE ATT&CK.

Relevant competencies: SOC operations, SIEM, detection engineering, incident triage, log analysis, network forensics and incident response.

### Phase 4 — Product Security Hardening

- [ ] Strengthen authentication and authorization.
- [ ] Validate tenant and account isolation.
- [ ] Implement secure secret management.
- [ ] Establish data retention and privacy controls.
- [ ] Expand structured audit logging.
- [ ] Document threat models and security architecture.
- [ ] Introduce secure deployment and recovery procedures.
- [ ] Perform independent security assessment.

Relevant competencies: Product security, IAM, RBAC, security architecture, risk management, audit logging and privacy engineering.

## Development Quality Gates

A module is considered development-complete when it has:

1. Defined assessment scope and authorization boundaries.
2. Documented vulnerability and remediation behavior.
3. Vulnerable, fixed and legitimate control cases.
4. Reproducible evidence collection.
5. Explicit detection and abstention semantics.
6. Measured accuracy on appropriate test data.
7. Documented limitations.
8. Regression and remediation verification.
9. Integration into the training and reporting interface.

Independent validation is a separate milestone.

## Project Limitations

This is an actively developed cybersecurity portfolio and training prototype.

It does not claim:

- Production-grade penetration testing.
- Comprehensive vulnerability detection.
- Generalized SQL injection detection accuracy.
- Enterprise-certified security.
- Live global attack attribution.
- Autonomous vulnerability exploitation.

All security testing must be conducted on owned, intentionally vulnerable, or explicitly authorized systems.

