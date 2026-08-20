import asyncio
import httpx

class KevClient:
    
    def __init__(self):
        self._kev_cache: set[str] | None = None
        self.feed_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    async def fetch_kev_set(self) -> set[str]:

        if self._kev_cache is not None:
            return self._kev_cache
            
        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                response = await client.get(self.feed_url)
                response.raise_for_status()
                data = response.json()
                vulnerabilities = data.get("vulnerabilities", [])
                
                self._kev_cache = {vuln["cveID"] for vuln in vulnerabilities if "cveID" in vuln}
                return self._kev_cache
            except Exception:
                return set()

    async def is_in_kev(self, cve_id: str) -> bool:
        
        kev_set = await self.fetch_kev_set()
        return cve_id in kev_set
