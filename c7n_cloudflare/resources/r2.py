"""cloudflare.r2-bucket: R2 buckets, plus per-bucket detail, lifecycle and storage filters.

Token permissions (read): Workers R2 Storage; Account Analytics for the
`cold-standard-storage` filter. Lists buckets in the default jurisdiction only
(EU/FedRAMP buckets need a jurisdiction header).
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from c7n.filters import Filter
from c7n.utils import local_session, type_schema

from ..client import CloudflareError
from ..provider import resources
from ..query import AccountResourceManager, DetailFilter, TypeInfo

log = logging.getLogger("custodian.cloudflare")

# R2 bills decimal GB (10^9 bytes)
GB = 1000 ** 3


@resources.register("r2-bucket")
class R2Bucket(AccountResourceManager):
    """R2 buckets (`GET /accounts/{id}/r2/buckets`): name, creation_date, location, storage_class."""

    class resource_type(TypeInfo):
        path = "/accounts/{account_id}/r2/buckets"
        kind = "r2-bucket"
        date = "creation_date"
        default_report_fields = ("name", "location", "storage_class", "creation_date")

    def list_account(self, session: Any, account_id: str) -> Iterable[Dict[str, Any]]:
        return session.paginate_cursor(self.resource_type.path.format(account_id=account_id), "buckets",
                                       per_page=1000)


def bucket_path(bucket: Dict[str, Any], path: str) -> str:
    return f"/accounts/{bucket['account']['id']}/r2/buckets/{bucket['name']}/{path}"


def lifecycle_rules(session: Any, bucket: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The bucket's lifecycle rules (read once per bucket; none when it has no configuration)."""
    if "c7n:lifecycle" not in bucket:
        bucket["c7n:lifecycle"] = (session.get_optional(bucket_path(bucket, "lifecycle")) or {}).get("rules") or []
    return bucket["c7n:lifecycle"]


def bucket_wide(rule: Dict[str, Any]) -> bool:
    """An enabled rule for the whole bucket (empty prefix)."""
    return bool(rule.get("enabled")) and not (rule.get("conditions") or {}).get("prefix")


def age_days(condition: Optional[Dict[str, Any]]) -> Optional[float]:
    """Days of an `Age` condition (`maxAge` is in seconds); None for `Date` conditions."""
    max_age = (condition or {}).get("maxAge")
    if (condition or {}).get("type", "Age") != "Age" or not isinstance(max_age, (int, float)):
        return None
    return round(max_age / 86400, 1)


@R2Bucket.filter_registry.register("bucket-detail")
class BucketDetailFilter(DetailFilter):
    """Match on `GET /accounts/{id}/r2/buckets/{name}/{path}`, e.g. `path: domains/managed`
    (the public r2.dev URL) with `key: value.enabled`, or `path: cors`.

    :example:

    .. code-block:: yaml

        filters:
          - type: bucket-detail
            path: domains/managed
            key: value.enabled
            value: true
    """

    schema = type_schema("bucket-detail", rinherit=DetailFilter.schema, required=["path"],
                         path={"type": "string", "pattern": "^[a-z0-9_/]+$"})

    def detail_path(self, resource: Dict[str, Any]) -> str:
        return bucket_path(resource, self.data["path"])


@R2Bucket.filter_registry.register("multipart-abort-rule")
class MultipartAbortRuleFilter(Filter):
    """Buckets by whether an enabled lifecycle rule for the whole bucket (empty prefix)
    aborts incomplete multipart uploads. Stores `leftsize.multipartAbortDays` (None
    without such a rule) and `leftsize.lifecycleRuleCount`.

    :example:

    .. code-block:: yaml

        filters:
          - type: multipart-abort-rule
            present: false
    """

    schema = type_schema("multipart-abort-rule", present={"type": "boolean"})

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        session = local_session(self.manager.session_factory)
        want = self.data.get("present", True)
        matched = []
        for r in resources:
            summary = r.setdefault("leftsize", {})
            if "multipartAbortDays" not in summary:
                rules = lifecycle_rules(session, r)
                ages = [
                    age_days((rule.get("abortMultipartUploadsTransition") or {}).get("condition"))
                    for rule in rules
                    if bucket_wide(rule) and rule.get("abortMultipartUploadsTransition")
                ]
                ages = [a for a in ages if a is not None]
                summary["multipartAbortDays"] = min(ages) if ages else None
                summary["lifecycleRuleCount"] = len(rules)
            if (summary["multipartAbortDays"] is not None) == want:
                matched.append(r)
        return matched


STORAGE_QUERY = """
query ($accountTag: string!, $storageStart: Date!, $readStart: Date!, $end: Date!) {
  viewer {
    accounts(filter: {accountTag: $accountTag}) {
      storage: r2StorageAdaptiveGroups(limit: 10000, filter: {date_geq: $storageStart, date_leq: $end},
                                       orderBy: [date_DESC]) {
        max { payloadSize metadataSize objectCount }
        dimensions { bucketName storageClass date }
      }
      reads: r2OperationsAdaptiveGroups(limit: 10000, filter: {date_geq: $readStart, date_leq: $end}) {
        sum { responseBytes }
        dimensions { bucketName storageClass }
      }
    }
  }
}
"""

# GraphQL Analytics allows at most 31 days per query (READ_DAYS full days plus today)
READ_DAYS = 30
# Rows per dataset in STORAGE_QUERY; a full page means the list may be cut off
ROW_LIMIT = 10000
# Storage is sampled during the day; the latest day with a sample counts
STORAGE_DAYS = 3


@R2Bucket.filter_registry.register("cold-standard-storage")
class ColdStandardStorageFilter(Filter):
    """Buckets with at least `min_gb` in the Standard storage class whose Standard objects
    were read (bytes retrieved) for at most `max_read_ratio` of their size in the last 30
    days, the case where Infrequent Access costs less.

    Skipped: buckets younger than 30 days (no full read history), buckets with an enabled
    bucket-wide lifecycle rule that already moves objects to Infrequent Access, and
    buckets whose objects a bucket-wide rule deletes within 30 days or at 30 days (Infrequent Access
    bills at least 30 days). Accounts whose analytics can't be read are skipped, not
    treated as unread.

    Stores in `leftsize`: `standardStorageBytes`, `standardStorageGB`, `standardObjectCount`,
    `infrequentAccessStorageGB`, `standardReadGB`, `readDays`, `prefixTransitionRules`
    (enabled rules moving a prefix to Infrequent Access).

    :example:

    .. code-block:: yaml

        filters:
          - type: cold-standard-storage
            min_gb: 500
            max_read_ratio: 0.25
    """

    schema = type_schema("cold-standard-storage", min_gb={"type": "number", "minimum": 0},
                         max_read_ratio={"type": "number", "minimum": 0})
    permissions = ("Account Analytics Read",)

    def usage(self, session: Any, account_id: str) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, int]]]:
        """(storage per bucket and class: latest day's bytes and objects, bytes read per bucket and class)."""
        end = datetime.now(timezone.utc).date()
        data = session.graphql(STORAGE_QUERY, {
            "accountTag": account_id, "end": end.isoformat(),
            "storageStart": (end - timedelta(days=STORAGE_DAYS)).isoformat(),
            # Both bounds are inclusive and today is still running: READ_DAYS full days plus
            # today so far (31 dates, the most Analytics allows), like the Workers `invocations` filter
            "readStart": (end - timedelta(days=READ_DAYS)).isoformat()})
        # Per bucket: the latest day with a storage sample, and per class its bytes and objects
        # that day. A class without a row on the bucket's latest day counts as empty (moved away).
        latest: Dict[str, str] = {}
        samples: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {}
        reads: Dict[str, Dict[str, int]] = {}
        for account in (data.get("viewer") or {}).get("accounts") or []:
            for dataset in ("storage", "reads"):
                if len(account.get(dataset) or []) >= ROW_LIMIT:
                    # A cut-off list would turn missing buckets into unread ones
                    raise CloudflareError("/graphql", 200, [{"message": f"R2 {dataset} analytics hit the "
                                                             f"{ROW_LIMIT}-row limit for account {account_id}"}])
            for row in account.get("storage") or []:
                dims = row.get("dimensions") or {}
                name, cls, day = dims.get("bucketName"), storage_class(dims.get("storageClass")), dims.get("date") or ""
                if not name:
                    continue
                latest[name] = max(latest.get(name, ""), day)
                peak = row.get("max") or {}
                samples.setdefault((name, day), {})[cls] = {
                    "objects": int(peak.get("objectCount") or 0),
                    "bytes": int(peak.get("payloadSize") or 0) + int(peak.get("metadataSize") or 0)}
            for row in account.get("reads") or []:
                dims = row.get("dimensions") or {}
                name, cls = dims.get("bucketName"), storage_class(dims.get("storageClass"))
                if name:
                    per_class = reads.setdefault(name, {})
                    per_class[cls] = per_class.get(cls, 0) + int((row.get("sum") or {}).get("responseBytes") or 0)
        storage = {name: samples.get((name, day), {}) for name, day in latest.items()}
        return storage, reads

    def process(self, resources: List[Dict[str, Any]], event: Any = None) -> List[Dict[str, Any]]:
        session = local_session(self.manager.session_factory)
        min_bytes = self.data.get("min_gb", 500) * GB
        max_ratio = self.data.get("max_read_ratio", 0.25)
        oldest = datetime.now(timezone.utc) - timedelta(days=READ_DAYS)
        accounts = {r["account"]["id"] for r in resources}
        per_account: Dict[str, Any] = {}
        matched = []
        for r in resources:
            account_id = r["account"]["id"]
            if account_id not in per_account:
                try:
                    per_account[account_id] = self.usage(session, account_id)
                except CloudflareError as e:
                    if len(accounts) == 1:
                        raise
                    # Skip the account: unavailable analytics aren't zero reads
                    log.warning("Skipped R2 analytics of account %s: %s", account_id, e)
                    per_account[account_id] = None
            if per_account[account_id] is None:
                continue
            storage, reads = per_account[account_id]
            standard = (storage.get(r["name"]) or {}).get("Standard") or {}
            stored = standard.get("bytes", 0)
            read = (reads.get(r["name"]) or {}).get("Standard", 0)
            if stored < min_bytes or read > stored * max_ratio or not created_before(r, oldest):
                continue
            rules = lifecycle_rules(session, r)
            transitions = [rule for rule in rules if rule.get("enabled") and rule.get("storageClassTransitions")]
            if any(bucket_wide(rule) for rule in transitions):
                continue
            deletions = [(rule.get("deleteObjectsTransition") or {}).get("condition")
                         for rule in rules if bucket_wide(rule) and rule.get("deleteObjectsTransition")]
            if any(deletes_within(condition, READ_DAYS) for condition in deletions):
                continue
            ia = (storage.get(r["name"]) or {}).get("InfrequentAccess") or {}
            r.setdefault("leftsize", {}).update({
                "standardStorageBytes": stored,
                "standardStorageGB": round(stored / GB, 1),
                "standardObjectCount": standard.get("objects", 0),
                "infrequentAccessStorageGB": round(ia.get("bytes", 0) / GB, 1),
                "standardReadGB": round(read / GB, 1),
                "readDays": READ_DAYS,
                "prefixTransitionRules": len(transitions),
                "lifecycleRuleCount": len(rules),
            })
            matched.append(r)
        return matched


def deletes_within(condition: Optional[Dict[str, Any]], days: int) -> bool:
    """Whether a deletion condition removes objects within `days`: an age up to it, or a date
    at most `days` from now (a 30-day transition would then coincide with deletion)."""
    age = age_days(condition)
    if age is not None:
        return age <= days
    date = (condition or {}).get("date")
    if (condition or {}).get("type") != "Date" or not date:
        return False
    try:
        when = datetime.fromisoformat(str(date).replace("Z", "+00:00"))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when <= datetime.now(timezone.utc) + timedelta(days=days)


def storage_class(value: Optional[str]) -> str:
    """`Standard` or `InfrequentAccess`, whichever spelling analytics uses (API: InfrequentAccess,
    S3: STANDARD_IA); unknown values are kept as given."""
    key = "".join(ch for ch in (value or "standard").lower() if ch.isalpha())
    if key in ("infrequentaccess", "standardia"):
        return "InfrequentAccess"
    return "Standard" if key == "standard" else str(value)


def created_before(bucket: Dict[str, Any], moment: datetime) -> bool:
    """Whether the bucket was created before `moment` (unknown creation dates count as old)."""
    created = bucket.get("creation_date")
    if not created:
        return True
    try:
        return datetime.fromisoformat(str(created).replace("Z", "+00:00")) < moment
    except ValueError:
        return True
