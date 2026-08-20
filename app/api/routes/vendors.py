from fastapi import APIRouter
import httpx

router = APIRouter()

@router.get("/domain-check")
async def domain_check(domain: str):
    url = f"https://{domain}"
    result = {
        "domain": domain,
        "reachable": False,
        "https": True,
        "status_code": None,
        "error": None
    }
    
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.head(url)
            result["reachable"] = True 
            result["status_code"] = response.status_code
    except Exception as e:
        result["error"] = str(e)
        
    return result
