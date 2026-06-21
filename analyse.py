"""
GuardDuty AI Analyse Lambda
-----------------------------
Deployed in: security account
Endpoint:    POST /analyse  (API Gateway)

Receives a GuardDuty finding JSON from the dashboard,
retrieves the Anthropic API key from Secrets Manager,
calls the Anthropic Messages API, and returns the streamed
analysis back to the dashboard.

The Anthropic API key NEVER leaves AWS — it is retrieved
at runtime from Secrets Manager and used server-side only.

Environment variables:
  SECRET_NAME  - Secrets Manager secret name containing the Anthropic API key
                 default: "guardduty-dashboard/anthropic-api-key"

Secret format (store as plaintext string, not JSON):
  sk-ant-api03-...
"""

import boto3
import json
import logging
import os
import urllib.request
import urllib.error

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Restrict CORS to the CloudFront dashboard domain (set via Lambda env var)
# Falls back to * only if not configured — should always be set in production
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")

SECRET_NAME = os.environ.get("SECRET_NAME", "guardduty-dashboard/anthropic-api-key")

_cached_key = None   # module-level cache so warm Lambda reuses it


def get_api_key() -> str:
    """Retrieve Anthropic API key from Secrets Manager. Cached after first call."""
    global _cached_key
    if _cached_key:
        return _cached_key
    client = boto3.client("secretsmanager")
    resp = client.get_secret_value(SecretId=SECRET_NAME)
    _cached_key = resp["SecretString"].strip()
    return _cached_key


def cors_headers() -> dict:
    return {
        "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "POST,OPTIONS",
        "Content-Type": "application/json",
    }


def build_prompt(finding: dict) -> str:
    return f"""You are a senior AWS security analyst. Analyse this GuardDuty finding and provide a clear, structured investigation summary.

Finding JSON:
{json.dumps(finding, indent=2, default=str)}

Provide your analysis in exactly this format:

**What happened**
[1-3 sentences describing the specific event in plain English — who/what did what, to what resource]

**Why GuardDuty flagged it**
[Explain the detection logic — what pattern or threat intelligence triggered this finding type]

**Severity assessment**
[Your assessment of the real-world risk considering the resource type, account context, and finding details. State whether this looks like a genuine threat or potential false positive and why]

**Immediate actions**
[3-5 specific numbered investigation steps the analyst should take right now]

**False positive indicators**
[Any signs in the finding data that suggest this could be benign — be specific]

Be concise and specific. Reference actual values from the finding (IPs, resource IDs, API calls) not generic advice."""


def lambda_handler(event, context):
    # CORS preflight
    if event.get("httpMethod") == "OPTIONS":
        return {"statusCode": 200, "headers": cors_headers(), "body": ""}

    if event.get("httpMethod") != "POST":
        return {"statusCode": 405, "headers": cors_headers(), "body": json.dumps({"error": "Method not allowed"})}

    # Parse finding from request body
    try:
        body = json.loads(event.get("body") or "{}")
        finding = body.get("finding")
        if not finding:
            return {"statusCode": 400, "headers": cors_headers(),
                    "body": json.dumps({"error": "Missing 'finding' in request body"})}
    except json.JSONDecodeError:
        return {"statusCode": 400, "headers": cors_headers(),
                "body": json.dumps({"error": "Invalid JSON body"})}

    # Retrieve API key
    try:
        api_key = get_api_key()
    except Exception as e:
        logger.error(f"Failed to retrieve API key from Secrets Manager: {e}")
        return {"statusCode": 500, "headers": cors_headers(),
                "body": json.dumps({"error": "Failed to retrieve API key. Check SECRET_NAME env var and IAM permissions."})}

    # Call Anthropic API (non-streaming — API Gateway doesn't support true streaming)
    # Response is returned in full; the dashboard renders it progressively via JS
    payload = json.dumps({
        "model": "claude-sonnet-4-20250514",
        "max_tokens": 1024,
        "messages": [{"role": "user", "content": build_prompt(finding)}],
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            response_body = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        logger.error(f"Anthropic API error {e.code}: {err_body}")
        return {"statusCode": 502, "headers": cors_headers(),
                "body": json.dumps({"error": f"Anthropic API error {e.code}: {err_body}"})}
    except Exception as e:
        logger.error(f"Request to Anthropic failed: {e}")
        return {"statusCode": 502, "headers": cors_headers(),
                "body": json.dumps({"error": str(e)})}

    # Extract text from response
    analysis = ""
    for block in response_body.get("content", []):
        if block.get("type") == "text":
            analysis += block["text"]

    logger.info(f"Analysis complete for finding {finding.get('Id','unknown')} "
                f"({response_body.get('usage',{}).get('output_tokens','?')} tokens)")

    return {
        "statusCode": 200,
        "headers": cors_headers(),
        "body": json.dumps({"analysis": analysis}),
    }
