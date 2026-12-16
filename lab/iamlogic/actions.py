"""A catalogue of real AWS action names used to keep counterexamples readable.

By default the analyser assumes every request uses one of these actions. That
is an assumption, not a fact: a proof covers only the actions in the
catalogue. Exercise 4 asks you to switch it off (``Analyzer(closed_actions=False)``)
and see what changes.
"""

CATALOGUE: dict[str, list[str]] = {
    "s3": [
        "AbortMultipartUpload", "BypassGovernanceRetention", "CreateBucket", "DeleteBucket",
        "DeleteBucketPolicy", "DeleteObject", "DeleteObjectTagging", "DeleteObjectVersion",
        "GetBucketAcl", "GetBucketLocation", "GetBucketLogging", "GetBucketPolicy",
        "GetBucketPublicAccessBlock", "GetBucketVersioning", "GetEncryptionConfiguration",
        "GetLifecycleConfiguration", "GetObject", "GetObjectAcl", "GetObjectLegalHold",
        "GetObjectRetention", "GetObjectTagging", "GetObjectVersion", "ListBucket",
        "ListBucketVersions", "ListMultipartUploadParts", "PutBucketAcl", "PutBucketLogging", "PutBucketPolicy", "PutBucketPublicAccessBlock",
        "PutBucketVersioning", "PutEncryptionConfiguration", "PutLifecycleConfiguration",
        "PutObject", "PutObjectAcl", "PutObjectLegalHold", "PutObjectRetention",
        "PutObjectTagging", "ReplicateObject", "RestoreObject",
    ],
    "iam": [
        "AttachRolePolicy", "AttachUserPolicy", "CreateAccessKey", "CreatePolicyVersion",
        "CreateUser", "DeleteUser", "GetRole", "ListRoles", "PassRole", "PutRolePolicy",
        "UpdateAssumeRolePolicy",
    ],
    "sts": ["AssumeRole", "GetCallerIdentity"],
    "kms": ["Decrypt", "Encrypt", "GenerateDataKey", "PutKeyPolicy", "ScheduleKeyDeletion"],
    "cloudtrail": ["DeleteTrail", "StopLogging", "LookupEvents"],
    "ec2": ["DescribeInstances", "RunInstances", "TerminateInstances"],
}

# S3 actions that act on objects (arn:aws:s3:::bucket/key); all other S3 actions
# in the catalogue act on buckets (arn:aws:s3:::bucket).
S3_OBJECT_ACTIONS = {
    name for name in CATALOGUE["s3"]
    if "Object" in name or name in ("AbortMultipartUpload", "BypassGovernanceRetention",
                                    "ListMultipartUploadParts")
}

# IAM action names are case-insensitive. The encoder works with lower-case
# names; this map restores the documented spelling for display.
CANONICAL: dict[str, str] = {
    f"{svc}:{name}".lower(): f"{svc}:{name}" for svc, names in CATALOGUE.items() for name in names
}

ALL_ACTIONS: list[str] = sorted(CANONICAL)
