# Project Guardian 2.0: PII Detector Deployment Strategy

## Overview
To address Flixkart's identified PII leakage vulnerabilities through unmonitored assets, external API integration logs, and unsanitized endpoints, I propose deploying the PII Detector & Redactor as a custom plugin within the API Gateway. This approach ensures real-time PII detection and redaction at the network ingress layer, preventing sensitive data from being logged, stored, or exposed in internal systems, while maintaining low latency and high scalability.

## Deployment Strategy: API Gateway Plugin
- **Location**: The PII Detector will be integrated as a custom plugin in an API Gateway (e.g., Kong, NGINX Ingress Controller, or AWS API Gateway). It will intercept and process all incoming and outgoing data streams, including API payloads, headers, and logs, at the network ingress layer.

- **Implementation Details**:
  - The plugin will hook into the request/response lifecycle of the API Gateway, scanning JSON payloads, query parameters, and headers for PII using the provided Python-based `PIIDetector` class.
  - PII detection leverages regex patterns for standalone PII (phone numbers, Aadhar, passports, UPI IDs) and combinatorial logic for contextual PII (name + email, address + device ID, etc.).
  - Redaction replaces sensitive fields with masked values (e.g., `98XXXXXX12` for phones, `[REDACTED_ADDRESS]` for addresses) before data is forwarded to downstream services or logs.
  - The plugin will be written in Lua (for Kong/NGINX) or Python/Lambda (for AWS API Gateway), ensuring compatibility with existing gateway infrastructure.

- **Rationale**:
  - **Effectiveness**: Deploying at the API Gateway ensures centralized PII protection for all external API integrations and internal endpoints, addressing the root cause of the breach (unsanitized logs and unmonitored assets). It prevents PII from reaching logs, databases, or internal web applications, mitigating risks of fraudulent orders and scams.
  - **Scalability**: API Gateways are built for high-throughput environments like e-commerce. The plugin scales with gateway instances in a Kubernetes cluster, handling millions of requests per second. The regex-based detection is computationally lightweight, avoiding bottlenecks.
  - **Latency**: The detector's regex and rule-based logic adds minimal overhead (<1ms per request, based on similar implementations). Asynchronous processing and caching of common patterns further reduce latency, meeting real-time requirements.
  - **Cost-Effectiveness**: Leverages existing API Gateway infrastructure, avoiding additional compute costs. Open-source gateways like Kong minimize licensing fees, and the plugin’s lightweight design ensures negligible resource usage compared to sidecar or DaemonSet approaches.
  - **Ease of Integration**: The plugin is modular, deployable via CI/CD pipelines in minutes. It supports route-specific configuration (e.g., targeting sensitive endpoints like `/orders` or `/user-profile`) and allows A/B testing or rollback without downtime. No changes to application code or microservices are required.

## Alternative Approaches Considered
- **Sidecar Container (Kubernetes)**: Deploying the detector as a sidecar per microservice ensures granular control but increases resource usage and complexity, especially for Flixkart’s likely hybrid architecture. It’s overkill for centralized ingress traffic.
- **DaemonSet (Node-Level)**: Useful for scanning logs (e.g., via Fluentd/Fluent Bit), but less effective for real-time API traffic compared to the gateway’s application-aware context.
- **Browser Extension**: Ineffective for server-side leaks, as it only protects client-side rendering, not API logs or backend storage.
- **Network-Level (WAF)**: A Web Application Firewall could filter traffic but lacks the contextual awareness needed for accurate PII detection in JSON payloads.

## Monitoring and Maintenance
- **Logging**: Non-PII metadata (e.g., detection frequency, redacted field counts) will be logged to monitor performance and identify new PII patterns.
- **Updates**: The plugin will support hot updates to regex patterns and rules via configuration files, ensuring adaptability to new PII formats without redeployment.
- **Alerts**: Integration with monitoring tools (e.g., Prometheus, ELK Stack) will trigger alerts for high PII detection rates, indicating potential new vulnerabilities.

## Conclusion
Deploying the PII Detector as an API Gateway plugin provides a robust, scalable, and low-latency solution to prevent PII leaks at the ingress layer. It addresses Flixkart’s vulnerabilities comprehensively, aligns with the goals of "Project Guardian 2.0," and integrates seamlessly into existing infrastructure, ensuring protection against fraud while maintaining performance and cost efficiency.
