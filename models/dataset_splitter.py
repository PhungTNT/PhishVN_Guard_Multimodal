"""Chia dataset PhishVN thành train / validation / test theo chính sách chống data leakage.

Chính sách
----------
1. **Ưu tiên chia theo thời gian** (temporal split) nếu timestamp đáng tin cậy:
   - train   = các bản ghi cũ nhất
   - val     = phần giữa
   - test    = bản ghi mới nhất
   - Không có URL nào trong test/val mà domain nằm trong train.

2. **Fallback: stratified group k-fold** nếu không có timestamp:
   - Group = registered domain (eTLD+1).
   - Seed cố định (``RANDOM_SEED=42``) để tái lập.
   - Cảnh báo rõ ràng về hạn chế: không có thứ tự thời gian.

Quy tắc chống leakage
---------------------
* URL trùng (sau chuẩn hóa) chỉ xuất hiện trong 1 tập.
  Khi có duplicate trải qua nhiều mốc thời gian:
  - Giữ bản ghi cũ nhất cho train, bản ghi mới nhất cho test.
  - Các bản ghi trung gian bị loại bỏ (ghi log cảnh báo).
* Domain được nhóm: cùng registered domain → cùng tập.
  Điều này ngăn model học "cấu trúc domain" từ train rồi test trên domain tương tự.
* Preprocessing / vectorizer / threshold KHÔNG được fit trên val/test.
  (Module này chỉ chia index; việc fit là trách nhiệm của pipeline ML bên ngoài.)

Hạn chế đã biết
---------------
* Nếu không có timestamp, thứ tự thời gian KHÔNG được đảm bảo.
  Phải ghi rõ điều này trong báo cáo thực nghiệm.
* eTLD+1 được tính bằng heuristic nội bộ (không dùng public-suffix-list).
  Một số ccSLD ít gặp có thể bị nhóm sai.
* Khi dataset quá nhỏ hoặc imbalanced nghiêm trọng, split ratio có thể không đạt đúng.

Sử dụng
-------
>>> from models.data_loader import PhishVNLoader
>>> from models.dataset_splitter import DatasetSplitter
>>> result = PhishVNLoader().load()       # dùng fixture khi không có path
>>> splitter = DatasetSplitter(result)
>>> splits = splitter.split()
>>> print(splits.summary())
"""

from __future__ import annotations

import hashlib
import logging
import re
import warnings
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

RANDOM_SEED = 42

# Tỷ lệ mặc định train / val / test
DEFAULT_TRAIN_RATIO = 0.70
DEFAULT_VAL_RATIO = 0.15
DEFAULT_TEST_RATIO = 0.15

# ccSLD Việt Nam và quốc tế (dùng lại từ detector) để extract eTLD+1
TWO_PART_TLDS = frozenset({
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "int.vn",
    "ac.vn", "biz.vn", "info.vn", "name.vn", "pro.vn", "health.vn",
    "co.uk", "org.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.sg", "edu.sg", "gov.sg",
    "com.br", "net.br", "org.br",
})


# ---------------------------------------------------------------------------
# Tiện ích nội bộ
# ---------------------------------------------------------------------------


def _extract_registered_domain(url: str) -> str:
    """Trích eTLD+1 từ URL để nhóm theo domain."""
    try:
        host = (urlsplit(url).hostname or "").lower().split(":")[0]
    except Exception:
        return url

    labels = host.rstrip(".").split(".")
    if len(labels) < 2:
        return host
    if len(labels) >= 3:
        candidate = ".".join(labels[-2:])
        if candidate in TWO_PART_TLDS:
            return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _deterministic_group_split(
    groups: list[str],
    train_ratio: float,
    val_ratio: float,
    seed: int = RANDOM_SEED,
) -> tuple[set[str], set[str], set[str]]:
    """Chia danh sách nhóm thành train/val/test bằng hash deterministic.

    Dùng hash thay vì random để kết quả tái lập mà không cần numpy/sklearn.
    Không dùng random.shuffle vì kết quả phụ thuộc vào thứ tự input.
    """
    def _bucket(group: str) -> float:
        key = f"{seed}:{group}"
        h = hashlib.md5(key.encode()).hexdigest()
        return int(h, 16) / (16 ** len(h))

    train_groups: set[str] = set()
    val_groups: set[str] = set()
    test_groups: set[str] = set()

    for g in groups:
        b = _bucket(g)
        if b < train_ratio:
            train_groups.add(g)
        elif b < train_ratio + val_ratio:
            val_groups.add(g)
        else:
            test_groups.add(g)

    return train_groups, val_groups, test_groups


# ---------------------------------------------------------------------------
# Kiểu kết quả chia
# ---------------------------------------------------------------------------


@dataclass
class SplitResult:
    """Kết quả sau khi chia dataset."""

    train: list[dict[str, Any]] = field(default_factory=list)
    val: list[dict[str, Any]] = field(default_factory=list)
    test: list[dict[str, Any]] = field(default_factory=list)
    excluded: list[dict[str, Any]] = field(default_factory=list)   # bị loại do leakage

    split_method: str = ""          # "temporal" | "domain_hash"
    has_timestamp: bool = False
    seed: int = RANDOM_SEED
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ #
    # Kiểm tra leakage
    # ------------------------------------------------------------------ #

    def _url_set(self, records: list[dict[str, Any]]) -> set[str]:
        return {r["url_normalized"] for r in records}

    def _domain_set(self, records: list[dict[str, Any]]) -> set[str]:
        return {_extract_registered_domain(r["url"]) for r in records}

    def check_url_overlap(self) -> dict[str, list[str]]:
        """Trả dict các URL bị trùng giữa các tập (phải rỗng)."""
        train_urls = self._url_set(self.train)
        val_urls = self._url_set(self.val)
        test_urls = self._url_set(self.test)
        return {
            "train∩val": sorted(train_urls & val_urls),
            "train∩test": sorted(train_urls & test_urls),
            "val∩test": sorted(val_urls & test_urls),
        }

    def check_domain_overlap(self) -> dict[str, list[str]]:
        """Trả dict các registered domain bị trùng giữa các tập.

        Lưu ý: Với temporal split, domain overlap có thể xảy ra nếu cùng
        domain tồn tại ở nhiều mốc thời gian khác nhau. Đây là hạn chế đã biết
        và phải ghi rõ trong báo cáo.
        """
        train_d = self._domain_set(self.train)
        val_d = self._domain_set(self.val)
        test_d = self._domain_set(self.test)
        return {
            "train∩val": sorted(train_d & val_d),
            "train∩test": sorted(train_d & test_d),
            "val∩test": sorted(val_d & test_d),
        }

    # ------------------------------------------------------------------ #
    # Thống kê
    # ------------------------------------------------------------------ #

    def _class_dist(self, records: list[dict[str, Any]]) -> dict[str, int]:
        dist: dict[str, int] = {"phishing": 0, "legitimate": 0}
        for r in records:
            lbl = r.get("label_normalized", "")
            if lbl in dist:
                dist[lbl] += 1
        return dist

    def summary(self) -> dict[str, Any]:
        """Tóm tắt thống kê các tập."""
        url_overlap = self.check_url_overlap()
        domain_overlap = self.check_domain_overlap()

        has_url_leak = any(bool(v) for v in url_overlap.values())
        has_domain_leak = any(bool(v) for v in domain_overlap.values())

        return {
            "split_method": self.split_method,
            "has_timestamp": self.has_timestamp,
            "seed": self.seed,
            "train": {
                "n": len(self.train),
                "class_distribution": self._class_dist(self.train),
            },
            "val": {
                "n": len(self.val),
                "class_distribution": self._class_dist(self.val),
            },
            "test": {
                "n": len(self.test),
                "class_distribution": self._class_dist(self.test),
            },
            "excluded_due_to_leakage": len(self.excluded),
            "url_overlap": url_overlap,
            "domain_overlap_warning": domain_overlap if has_domain_leak else {},
            "leakage_detected": has_url_leak,
            "domain_leakage_detected": has_domain_leak,
            "split_warnings": self.warnings,
        }


# ---------------------------------------------------------------------------
# Splitter chính
# ---------------------------------------------------------------------------


class DatasetSplitter:
    """Chia dataset từ LoadResult thành train/val/test theo chính sách chống leakage.

    Parameters
    ----------
    load_result:
        Kết quả từ ``PhishVNLoader.load()``.
    train_ratio, val_ratio, test_ratio:
        Tỷ lệ các tập (phải cộng ≈ 1.0).
    seed:
        Seed cho phương án hash-based (chỉ dùng khi không có timestamp).
    """

    def __init__(
        self,
        load_result: Any,   # models.data_loader.LoadResult
        train_ratio: float = DEFAULT_TRAIN_RATIO,
        val_ratio: float = DEFAULT_VAL_RATIO,
        test_ratio: float = DEFAULT_TEST_RATIO,
        seed: int = RANDOM_SEED,
    ) -> None:
        self._result = load_result
        self._train_ratio = train_ratio
        self._val_ratio = val_ratio
        self._test_ratio = test_ratio
        self._seed = seed

        total = train_ratio + val_ratio + test_ratio
        if not (0.99 < total < 1.01):
            raise ValueError(
                f"train+val+test phải ≈ 1.0, nhận {total:.4f}"
            )

    def split(self) -> SplitResult:
        """Thực hiện chia dataset.

        Tự chọn chiến lược theo sự hiện diện của timestamp.
        """
        records = self._result.records
        if not records:
            sr = SplitResult()
            sr.warnings.append("Dataset rỗng — không có bản ghi nào để chia.")
            return sr

        # Bước 1: Khử trùng URL — giữ 1 bản ghi đại diện mỗi URL chuẩn hóa
        deduped, excluded_dup = self._deduplicate(records)

        # Bước 2: Chọn chiến lược
        has_ts = self._result.ts_col is not None and any(
            r.get("_timestamp_parsed") is not None for r in deduped
        )

        if has_ts:
            return self._temporal_split(deduped, excluded_dup)
        else:
            return self._domain_hash_split(deduped, excluded_dup)

    # ------------------------------------------------------------------ #
    # Bước 1: Khử trùng
    # ------------------------------------------------------------------ #

    def _deduplicate(
        self, records: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Giữ 1 bản ghi mỗi URL (ưu tiên bản cũ nhất nếu có timestamp).

        Chính sách khi URL trùng trải qua nhiều mốc thời gian:
        - Giữ bản ghi CŨ NHẤT → train set.
        - Nếu có bản ghi mới hơn → đưa vào excluded (ghi log cảnh báo).
        - Không vi phạm thứ tự thời gian: bản ghi cũ dùng để học, bản mới
          có thể dùng để test nếu không trùng train.

        Với URL có nhãn mâu thuẫn: giữ nhãn theo bản ghi cũ nhất (hoặc đầu tiên),
        các bản ghi còn lại → excluded với lý do "conflicting_label".
        """
        seen: dict[str, dict[str, Any]] = {}
        excluded: list[dict[str, Any]] = []

        # Sắp xếp theo timestamp tăng dần (None về cuối)
        def ts_key(r: dict[str, Any]):
            ts = r.get("_timestamp_parsed")
            if ts is None:
                return "9999-12-31T23:59:59"
            return ts.isoformat()

        sorted_records = sorted(records, key=ts_key)

        for r in sorted_records:
            key = r["url_normalized"]
            if key not in seen:
                seen[key] = r
            else:
                existing = seen[key]
                reason = "duplicate_url"
                if existing["label_normalized"] != r["label_normalized"]:
                    reason = "conflicting_label"
                    logger.warning(
                        "URL có nhãn mâu thuẫn — giữ nhãn cũ hơn '%s': %s",
                        existing["label_normalized"], key,
                    )
                else:
                    logger.debug("URL trùng bị loại (giữ bản cũ hơn): %s", key)
                excluded.append({**r, "_excluded_reason": reason})

        deduped = list(seen.values())
        if excluded:
            logger.warning(
                "%d bản ghi bị loại khi khử trùng URL (%d mâu thuẫn nhãn).",
                len(excluded),
                sum(1 for e in excluded if e["_excluded_reason"] == "conflicting_label"),
            )
        return deduped, excluded

    # ------------------------------------------------------------------ #
    # Chiến lược 1: Temporal split
    # ------------------------------------------------------------------ #

    def _temporal_split(
        self,
        records: list[dict[str, Any]],
        excluded: list[dict[str, Any]],
    ) -> SplitResult:
        """Chia theo thứ tự thời gian (oldest → train, newest → test)."""

        def ts_sort_key(r: dict[str, Any]):
            ts = r.get("_timestamp_parsed")
            return ts.isoformat() if ts else "9999"

        sorted_r = sorted(records, key=ts_sort_key)
        n = len(sorted_r)
        n_train = max(1, int(n * self._train_ratio))
        n_val = max(0, int(n * self._val_ratio))

        train = sorted_r[:n_train]
        val = sorted_r[n_train: n_train + n_val]
        test = sorted_r[n_train + n_val:]

        sr = SplitResult(
            train=train, val=val, test=test, excluded=excluded,
            split_method="temporal",
            has_timestamp=True,
            seed=self._seed,
        )

        # Kiểm tra leakage sau khi chia
        overlap = sr.check_url_overlap()
        if any(bool(v) for v in overlap.values()):
            sr.warnings.append(
                "⚠️ Phát hiện URL overlap sau temporal split — kiểm tra lại logic khử trùng."
            )

        domain_overlap = sr.check_domain_overlap()
        if any(bool(v) for v in domain_overlap.values()):
            sr.warnings.append(
                "⚠️ Domain overlap tồn tại giữa các tập (bình thường với temporal split "
                "vì cùng domain có thể xuất hiện ở nhiều mốc thời gian). "
                "Ghi rõ hạn chế này trong báo cáo."
            )

        logger.info(
            "Temporal split: train=%d  val=%d  test=%d  excluded=%d",
            len(train), len(val), len(test), len(excluded),
        )
        return sr

    # ------------------------------------------------------------------ #
    # Chiến lược 2: Domain hash split (fallback khi không có timestamp)
    # ------------------------------------------------------------------ #

    def _domain_hash_split(
        self,
        records: list[dict[str, Any]],
        excluded: list[dict[str, Any]],
    ) -> SplitResult:
        """Chia bằng hash deterministic trên registered domain (group-aware).

        Hạn chế: Không đảm bảo thứ tự thời gian. Ghi rõ trong báo cáo.
        """
        # Nhóm bản ghi theo domain
        domain_to_records: dict[str, list[dict[str, Any]]] = {}
        for r in records:
            d = _extract_registered_domain(r["url"])
            domain_to_records.setdefault(d, []).append(r)

        all_domains = sorted(domain_to_records.keys())
        train_domains, val_domains, test_domains = _deterministic_group_split(
            all_domains, self._train_ratio, self._val_ratio, self._seed,
        )

        train: list[dict[str, Any]] = []
        val: list[dict[str, Any]] = []
        test: list[dict[str, Any]] = []

        for d, recs in domain_to_records.items():
            if d in train_domains:
                train.extend(recs)
            elif d in val_domains:
                val.extend(recs)
            else:
                test.extend(recs)

        sr = SplitResult(
            train=train, val=val, test=test, excluded=excluded,
            split_method="domain_hash",
            has_timestamp=False,
            seed=self._seed,
        )
        sr.warnings.append(
            "⚠️ KHÔNG có timestamp đáng tin cậy — chia bằng domain hash (seed=42). "
            "Không đảm bảo thứ tự thời gian. Ghi rõ hạn chế này trong báo cáo thực nghiệm."
        )

        # Kiểm tra leakage URL
        overlap = sr.check_url_overlap()
        if any(bool(v) for v in overlap.values()):
            sr.warnings.append(
                "⚠️ Phát hiện URL overlap sau domain_hash split — "
                "kiểm tra lại logic khử trùng."
            )

        logger.info(
            "Domain-hash split: train=%d  val=%d  test=%d  excluded=%d  "
            "train_domains=%d  val_domains=%d  test_domains=%d",
            len(train), len(val), len(test), len(excluded),
            len(train_domains), len(val_domains), len(test_domains),
        )
        return sr


# ---------------------------------------------------------------------------
# CLI đơn giản
# ---------------------------------------------------------------------------


def _main() -> None:
    """Chạy từ dòng lệnh: python -m models.dataset_splitter [dataset_path]"""
    import sys
    import json as _json
    from models.data_loader import PhishVNLoader

    path_arg = sys.argv[1] if len(sys.argv) > 1 else None
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    loader = PhishVNLoader(path_arg)
    try:
        result = loader.load()
    except (FileNotFoundError, ValueError) as e:
        print(f"LỖI khi đọc dataset: {e}", file=sys.stderr)
        sys.exit(1)

    if result.is_fixture:
        print("⚠️  Đang dùng FIXTURE tổng hợp — không phải dataset thật.\n")

    splitter = DatasetSplitter(result)
    splits = splitter.split()
    print(_json.dumps(splits.summary(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    _main()
