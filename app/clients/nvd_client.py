import asyncio
import logging
from typing import Any
import httpx
from tenacity import retry, wait_exponential, stop_after_attempt, retry_if_exception_type

logger = logging.getLogger(__name__)

class NvdClient:
    
    def __init__(self, api_key: str | None = None):
        
        self.api_key = api_key
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    @retry(
        wait=wait_exponential(multiplier=1, min=2, max=10),
        stop=stop_after_attempt(4),
        retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.RequestError)),
        reraise=True
    )
    async def _fetch(self, client: httpx.AsyncClient, params: dict[str, Any]) -> dict:
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key
            
        response = await client.get(self.base_url, params=params, headers=headers)
        
        if response.status_code in (403, 429):
            response.raise_for_status()
            
        response.raise_for_status()
        return response.json()

    async def search_cves(self, keyword: str, max_results: int = 20) -> list[dict]:
        
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": max_results
        }
        
        results = []
        async with httpx.AsyncClient(timeout=15.0) as client:
            try:
                data = await self._fetch(client, params)
            except Exception as e:
                logger.error("NVD API request failed for keyword '%s': %s", keyword, e)
                return []
                
        vulnerabilities = data.get("vulnerabilities", [])
        for item in vulnerabilities:
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id")
            
            description = ""
            for desc in cve_data.get("descriptions", []):
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
                    
            cvss_score = None
            severity = None
            metrics = cve_data.get("metrics", {})
            
            metric_data = None
            if "cvssMetricV31" in metrics:
                metric_data = metrics["cvssMetricV31"][0].get("cvssData", {})
            elif "cvssMetricV30" in metrics:
                metric_data = metrics["cvssMetricV30"][0].get("cvssData", {})
            elif "cvssMetricV2" in metrics:
                metric_data = metrics["cvssMetricV2"][0].get("cvssData", {})
                
            if metric_data:
                cvss_score = metric_data.get("baseScore")
                severity = metric_data.get("baseSeverity")
                
            published_date = cve_data.get("published")
            last_modified = cve_data.get("lastModified")
            
            results.append({
                "cve_id": cve_id,
                "description": description,
                "cvss_score": cvss_score,
                "severity": severity,
                "published_date": published_date,
                "last_modified": last_modified
            })
            
        return results
