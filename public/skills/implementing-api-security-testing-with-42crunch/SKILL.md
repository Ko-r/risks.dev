---
name: implementing-api-security-testing-with-42crunch
description: Implements API security testing on the 42Crunch platform, combining
  API Audit for static analysis of OpenAPI definitions, API Conformance Scan for
  dynamic vulnerability testing, and API Protect for runtime threat prevention, integrated
  into CI/CD pipelines and IDEs. Use when shift-left testing APIs for OWASP API Security
  Top 10 vulnerabilities or setting up 42Crunch audit and conformance scanning.
domain: cybersecurity
subdomain: api-security
tags:
- api-security
- 42crunch
- openapi
- api-audit
- api-scan
- conformance-testing
- shift-left
- ci-cd-security
- owasp-api-top-10
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1552.001
---

# Implementing API Security Testing with 42Crunch

> **Note from risks.dev:** We changed this guide on December 26, 2026: replaced or removed a reference link that no longer works; removed a command-line tool from npm that isn't from 42Crunch, and scan and protection settings that 42Crunch doesn't have, and put the documented steps in their place; and updated GitHub actions built for Node 20, which GitHub has removed.

## Overview

42Crunch is an API security platform that combines Shift-Left security testing with Shield-Right runtime protection. It provides API Audit for static security analysis of OpenAPI definitions, API Conformance Scan for dynamic vulnerability detection, and API Protect for real-time threat prevention. The platform integrates into CI/CD pipelines and IDEs to identify OWASP API Security Top 10 vulnerabilities before and after deployment.


## When to Use

- When deploying or configuring implementing api security testing with 42crunch capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building or improving security architecture for this domain
- When conducting security assessments that require this implementation

## Prerequisites

- 42Crunch platform account (free tier available for evaluation)
- OpenAPI Specification (OAS) v2.0, v3.0, or v3.1 definitions for target APIs
- IDE with 42Crunch extension (VS Code, IntelliJ, or Eclipse)
- CI/CD pipeline (Jenkins, GitHub Actions, Azure DevOps, or GitLab CI)
- Running API instance for dynamic scanning (conformance scan)
- Docker, for scans on your own computer or build server

## Core Concepts

### API Audit (Static Analysis)

API Audit performs static security analysis of OpenAPI definitions without requiring a running API. It evaluates the specification against 300+ security checks organized into categories:

**Security Score Categories:**
- **Data Validation**: Schema definitions, parameter constraints, response validation
- **Authentication**: Security scheme definitions, scope requirements
- **Transport Security**: Server URL schemes, TLS requirements
- **Error Handling**: Error response definitions, information leakage prevention

**Running API Audit via VS Code Extension:**

1. Install the 42Crunch extension from the VS Code marketplace
2. Open an OpenAPI specification file (YAML or JSON)
3. Click the security audit icon in the editor toolbar
4. Review the security score (0-100) and individual findings
5. Address issues using the inline remediation guidance

**Example OpenAPI Definition with Security Controls:**

```yaml
openapi: 3.0.3
info:
  title: Secure User API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
    description: Production server (HTTPS only)
security:
  - BearerAuth: []
paths:
  /users/{userId}:
    get:
      operationId: getUserById
      summary: Retrieve user by ID
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: string
            format: uuid
            pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            maxLength: 36
      responses:
        '200':
          description: User details
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/User'
        '400':
          description: Invalid request
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        '401':
          description: Unauthorized
        '404':
          description: User not found
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
  schemas:
    User:
      type: object
      required:
        - id
        - email
      properties:
        id:
          type: string
          format: uuid
          readOnly: true
        email:
          type: string
          format: email
          maxLength: 254
        name:
          type: string
          maxLength: 100
          pattern: '^[a-zA-Z\s\-]+$'
      additionalProperties: false
    Error:
      type: object
      required:
        - code
        - message
      properties:
        code:
          type: integer
          format: int32
        message:
          type: string
          maxLength: 256
      additionalProperties: false
```

### API Conformance Scan (Dynamic Testing)

The conformance scan dynamically tests a running API against its OpenAPI contract to detect runtime vulnerabilities including OWASP API Security Top 10 issues:

Scan only test systems that you run yourself. The scan sends many wrong and unusual requests, and some can change data.

**Create a scan configuration:**

1. Open your API in 42Crunch Platform and click **API Scan > Add configuration > Version 2**.
2. Enter the address of the API and how to sign in to it, and click **Create scan configuration**.
3. Save the scan token you get. It tells the scan which API to test and how, so treat it like a password.
4. The **Environment** tab lists the variables for the API's own sign-in details. In the example below that's `SCAN42C_SECURITY_ACCESS_TOKEN`.

**Running the scan with Docker:**

```bash
docker run --rm \
  -e SCAN_TOKEN="$SCAN_TOKEN" \
  -e PLATFORM_SERVICE=services.us.42crunch.cloud:8001 \
  -e SCAN42C_SECURITY_ACCESS_TOKEN="$API_TOKEN" \
  42crunch/scand-agent:v2
```

The report appears under **API Scan** in 42Crunch Platform. If your company has its own platform address, use that instead of `us.42crunch.cloud`.

An earlier version of this guide installed `@42crunch/cicd-cli` from npm. That package isn't from 42Crunch, so don't install it, and remove it if you have it.

### CI/CD Pipeline Integration

**GitHub Actions Integration:**

```yaml
name: API Security Testing
on:
  push:
    paths:
      - 'api/**'
      - 'openapi/**'
jobs:
  api-security:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # To upload the results
    steps:
      - uses: actions/checkout@v7

      - name: 42Crunch API Audit
        uses: 42Crunch/api-security-audit-action@v4
        with:
          api-token: ${{ secrets.CRUNCH_API_TOKEN }}
          default-collection-name: "my-api-collection"
          min-score: 75
          upload-to-code-scanning: true

      - name: 42Crunch Conformance Scan
        if: github.ref == 'refs/heads/main'
        env:
          SCAN_TOKEN: ${{ secrets.CRUNCH_SCAN_TOKEN }}
          API_TOKEN: ${{ secrets.STAGING_API_TOKEN }}
        run: |
          docker run --rm \
            -e SCAN_TOKEN="$SCAN_TOKEN" \
            -e PLATFORM_SERVICE=services.us.42crunch.cloud:8001 \
            -e SCAN42C_SECURITY_ACCESS_TOKEN="$API_TOKEN" \
            42crunch/scand-agent:v2
```

**Jenkins Pipeline Integration:**

Install the plugin **REST API Static Security Testing** and save your API token in Jenkins as the kind **42Crunch API Token**. The ID below is the one you give it there.

```groovy
pipeline {
    agent any
    stages {
        stage('Audit and scan APIs') {
            steps {
                // Uploads the API definitions in the repository and fails below this score
                audit credentialsId: '42crunch-token-id', minScore: 75
                // Runs the scan configuration that's set as the reference for each API
                installCli logLevel: 'INFO'
                scan credentialsId: '42crunch-token-id'
            }
        }
    }
}
```

### API Protect (Runtime Protection)

42Crunch's API Firewall is a container that stands in front of the API. It blocks requests and answers that don't match the OpenAPI definition:

1. In 42Crunch Platform, click **Protect**, choose the API and click **Configure protection**. The definition should score at least 70 points in the audit first.
2. Save the protection token you get, for example as a Kubernetes secret. The firewall loads its rules with it.
3. Start the firewall with one of [42Crunch's guides](https://docs.42crunch.com/latest/content/tasks/protect_apis.htm) for Kubernetes, Azure, Google Cloud or Amazon ECS, and set these variables:

| Variable | Meaning |
|----------|---------|
| `PROTECTION_TOKEN` | The token from step 2 |
| `LISTEN_PORT` | The port where the firewall accepts requests |
| `SERVER_NAME` | The host name of the API |
| `LISTEN_SSL_CERT`, `LISTEN_SSL_KEY` | The TLS certificate and key files |
| `TARGET_URL` | The address of the real API behind the firewall |

4. Make sure that nobody can reach the API except through the firewall.

## Remediation Workflow

When 42Crunch identifies issues, follow this remediation process:

1. **Triage**: Review findings sorted by severity (Critical, High, Medium, Low)
2. **Analyze**: Understand the specific security control missing from the OpenAPI definition
3. **Fix**: Apply the recommended changes to the specification
4. **Validate**: Re-run audit to confirm the score improvement
5. **Deploy**: Push the updated specification through the CI/CD pipeline

**Common Audit Findings and Fixes:**

| Finding | Severity | Fix |
|---------|----------|-----|
| No authentication defined | Critical | Add securitySchemes and security requirements |
| Missing input validation | High | Add type, format, pattern, maxLength constraints |
| Server URL uses HTTP | High | Change server URLs to HTTPS |
| No error responses defined | Medium | Add 4xx and 5xx response definitions |
| additionalProperties not restricted | Medium | Set additionalProperties: false on object schemas |
| Missing rate limiting | Medium | Add x-rateLimit extension or use API Protect |

## Key Security Checks

42Crunch evaluates APIs against these critical security areas:

- **BOLA Prevention**: Validates that object-level authorization patterns are defined
- **BFLA Prevention**: Checks for function-level access control definitions
- **Injection Prevention**: Ensures input parameters have proper type/format/pattern constraints
- **Data Exposure**: Verifies response schemas limit returned properties
- **Security Misconfiguration**: Checks authentication schemes, transport security, CORS settings
- **Mass Assignment**: Validates that request bodies use explicit property allowlists

## References

- 42Crunch documentation: https://docs.42crunch.com/latest/
- 42Crunch Documentation: https://docs.42crunch.com/
- Microsoft Defender for Cloud 42Crunch Integration: https://learn.microsoft.com/en-us/azure/defender-for-cloud/onboarding-guide-42crunch
- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x00-header/
- Jenkins Plugin for 42Crunch: https://plugins.jenkins.io/42crunch-security-audit/
