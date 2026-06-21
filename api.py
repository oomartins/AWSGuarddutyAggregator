"""
GuardDuty Dashboard API Lambda (v7)
--------------------------------------
Reads one JSON file per region (written by aggregator v2).
Maximum 11 S3 GET calls regardless of finding count — well within
API Gateway's 29 second hard timeout.

Query parameters:
  ?account=   filter by account ID
  ?region=    filter by specific region (reads only that region's file)
  ?severity=  minimum severity (default 7 = High+)
  ?type=      filter by finding type substring
  ?limit=     max results returned (default 100)
  ?id=        fetch single finding by ID
  ?full=1     include full raw JSON (used by detail panel)
"""

import boto3
import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ALLOWED_ORIGIN  = os.environ.get("ALLOWED_ORIGIN", "*")
FINDINGS_BUCKET = os.environ["FINDINGS_BUCKET"]

s3 = boto3.client("s3")


# ── S3 helpers ────────────────────────────────────────────────────────────────

def list_region_files(region=None):
    """
    List region findings files.
    With region filter: returns one specific file.
    Without: returns all region files (one per region, ~11 files).
    """
    if region:
        return [f"findings/region={region}/findings.json"]

    paginator = s3.get_paginator("list_objects_v2")
    keys = []
    for page in paginator.paginate(Bucket=FINDINGS_BUCKET, Prefix="findings/region="):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith("/findings.json"):
                keys.append(obj["Key"])
    logger.info(f"Found {len(keys)} region files")
    return keys


def load_region_file(key):
    """Load a region findings file from S3."""
    try:
        resp = s3.get_object(Bucket=FINDINGS_BUCKET, Key=key)
        return json.loads(resp["Body"].read())
    except Exception as e:
        logger.warning(f"Could not load {key}: {e}")
        return None


def cors_headers():
    return {
        "Access-Control-Allow-Origin":  ALLOWED_ORIGIN,
        "Access-Control-Allow-Headers": "Content-Type,x-api-key",
        "Access-Control-Allow-Methods": "GET,OPTIONS",
        "Content-Type": "application/json",
    }


def extract_resource(finding):
    r     = finding.get("Resource", {})
    rtype = r.get("ResourceType", "")
    if rtype == "Instance":
        return r.get("InstanceDetails", {}).get("InstanceId", "unknown")
    if rtype == "S3Bucket":
        buckets = r.get("S3BucketDetails", [])
        return buckets[0].get("Name", "unknown") if buckets else "unknown"
    if rtype == "AccessKey":
        return r.get("AccessKeyDetails", {}).get("UserName", "unknown")
    if rtype == "EKSCluster":
        return r.get("EksClusterDetails", {}).get("Name", "unknown")
    if rtype == "Container":
        return r.get("ContainerDetails", {}).get("Name", "unknown")
    return rtype or "unknown"


def summarise(finding):
    return {
        "id":          finding.get("Id", ""),
        "type":        finding.get("Type", ""),
        "title":       finding.get("Title", ""),
        "severity":    finding.get("Severity", 0),
        "account":     finding.get("AccountId", ""),
        "region":      finding.get("Region", ""),
        "resource":    extract_resource(finding),
        "updatedAt":   finding.get("UpdatedAt", ""),
        "harvestedAt": finding.get("_harvested_at", ""),
        "count":       finding.get("Service", {}).get("Count", 1),
    }


# ── main handler ──────────────────────────────────────────────────────────────

def lambda_handler(event, context):
    if event.get("httpMethod") == "OPTIONS":
        return {"statusCode": 200, "headers": cors_headers(), "body": ""}

    params       = event.get("queryStringParameters") or {}
    finding_id   = params.get("id")
    full_detail  = params.get("full") == "1"
    account      = params.get("account")
    region       = params.get("region")
    severity_min = float(params.get("severity", "7"))
    type_filter  = params.get("type", "").lower()
    limit        = int(params.get("limit", "100"))

    # ── single finding by ID ──────────────────────────────────────────────────
    if finding_id:
        # Search all region files for this finding ID
        keys = list_region_files()
        for key in keys:
            data = load_region_file(key)
            if not data:
                continue
            for finding in data.get("findings", []):
                if finding.get("Id") == finding_id:
                    entry = summarise(finding)
                    if full_detail:
                        entry["raw"] = finding
                    return {"statusCode": 200, "headers": cors_headers(),
                            "body": json.dumps({"findings": [entry], "summary": {"total": 1}}, default=str)}
        return {"statusCode": 404, "headers": cors_headers(),
                "body": json.dumps({"findings": [], "summary": {"total": 0}})}

    # ── list findings ─────────────────────────────────────────────────────────
    # Load region files — max 11 S3 GET calls total
    keys = list_region_files(region=region)
    logger.info(f"Loading {len(keys)} region file(s)")

    all_findings = []
    for key in keys:
        data = load_region_file(key)
        if not data:
            continue
        for finding in data.get("findings", []):
            # Apply filters
            if finding.get("Severity", 0) < severity_min:
                continue
            if account and finding.get("AccountId") != account:
                continue
            if type_filter and type_filter not in finding.get("Type", "").lower():
                continue
            all_findings.append(summarise(finding))

    # Sort by severity desc then most recently updated
    all_findings.sort(key=lambda f: (-f["severity"], f["updatedAt"]))

    # Summary on full filtered set — includes true account/region totals
    summary = {
        "total":          len(all_findings),
        "critical":       sum(1 for f in all_findings if f["severity"] >= 9),
        "high":           sum(1 for f in all_findings if 7 <= f["severity"] < 9),
        "medium":         sum(1 for f in all_findings if 4 <= f["severity"] < 7),
        "low":            sum(1 for f in all_findings if f["severity"] < 4),
        "total_accounts": len(set(f["account"] for f in all_findings)),
        "total_regions":  len(set(f["region"]  for f in all_findings)),
        "accounts":       sorted(set(f["account"] for f in all_findings)),
        "regions":        sorted(set(f["region"]  for f in all_findings)),
    }

    # Return top N by severity
    findings = all_findings[:limit]

    logger.info(f"Returning {len(findings)} of {summary['total']} matching findings")
    return {"statusCode": 200, "headers": cors_headers(),
            "body": json.dumps({"summary": summary, "findings": findings}, default=str)}
