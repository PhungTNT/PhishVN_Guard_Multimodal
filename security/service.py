"""Module Service/Bridge tích hợp hạ tầng mạng cho FastAPI.

Phụ trách: THÙY LINH (TV3 - Security & Infrastructure).
Đồ án: PhishVN Guard - CSR301 Group 2.

Cung cấp:
- InfrastructureService:
  * lookup_cached(domain): Tra cứu cache O(1) đồng bộ, không gọi mạng, đúng giao diện `sandbox.interface.InfrastructureProvider`.
  * get_infrastructure_async(url_or_domain, timeout): Tra cứu bất đồng bộ an toàn qua threadpool (`asyncio.to_thread`), không làm nghẽn event loop FastAPI.
  * Tự động bắt mọi ngoại lệ mạng/timeout và trả về `{"source": "unavailable"}` hợp lệ theo contract, không bao giờ làm sập FastAPI.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from security.domain_info import (
    DomainInfoCache,
    _GLOBAL_CACHE,
    extract_hostname,
    get_domain_info,
    to_api_contract_format,
    validate_domain_name,
)

logger = logging.getLogger("phishvn.security.service")


class InfrastructureService:
    """Service bridge tích hợp chức năng tra cứu hạ tầng M3 vào FastAPI an toàn."""

    def __init__(self, cache: DomainInfoCache | None = None, default_timeout: float = 3.0):
        self.cache = cache or _GLOBAL_CACHE
        self.default_timeout = float(default_timeout)

    def lookup_cached(self, *, domain: str) -> dict[str, Any] | None:
        """Tra cứu bộ nhớ đệm đồng bộ O(1), tuân thủ sandbox.interface.InfrastructureProvider.

        Chỉ đọc bộ nhớ đệm đã có sẵn, KHÔNG thực hiện bất kỳ network call nào.
        """
        clean_domain = extract_hostname(domain)
        if not clean_domain:
            return None
        cached = self.cache.get(clean_domain)
        if not cached:
            return None
        return to_api_contract_format(cached, source="cache")

    async def get_infrastructure_async(
        self,
        url_or_domain: str,
        timeout: float | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Tra cứu hạ tầng bất đồng bộ an toàn bằng threadpool (asyncio.to_thread).

        Bảo đảm:
        - Không làm nghẽn (block) event loop của FastAPI.
        - Không truy cập URL đầy đủ hay tải nội dung website, chỉ tra cứu hostname.
        - Giới hạn timeout chặt chẽ (mặc định 3.0s).
        - Khi gặp lỗi hoặc timeout, trả về `{"source": "unavailable"}` đúng chuẩn api-contract.json.
        """
        clean_domain = extract_hostname(url_or_domain)
        if not clean_domain:
            return {"source": "unavailable"}

        is_valid, _ = validate_domain_name(clean_domain)
        if not is_valid:
            return {"source": "unavailable"}

        # 1. Kiểm tra cache trước (O(1))
        if use_cache:
            cached_result = self.lookup_cached(domain=clean_domain)
            if cached_result is not None:
                return cached_result

        eff_timeout = float(timeout) if timeout is not None else self.default_timeout

        try:
            # 2. Thực thi blocking network I/O trong worker thread riêng biệt
            raw_data = await asyncio.wait_for(
                asyncio.to_thread(
                    get_domain_info,
                    clean_domain,
                    timeout=eff_timeout,
                    use_cache=use_cache,
                    cache_instance=self.cache,
                ),
                timeout=eff_timeout,
            )
            return to_api_contract_format(raw_data, source="live")
        except asyncio.TimeoutError:
            logger.warning("Tra cứu hạ tầng cho domain %s bị timeout sau %.1fs", clean_domain, eff_timeout)
            return {"source": "unavailable"}
        except Exception as exc:
            logger.error("Lỗi khi tra cứu hạ tầng cho domain %s: %s", clean_domain, exc)
            return {"source": "unavailable"}


# Khởi tạo instance mặc định sẵn sàng tích hợp
default_infrastructure_service = InfrastructureService()
