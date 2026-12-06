from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Any

from app.intelligence.loader import get_intelligence_loader

_TYPE_LABEL = {"services": "service", "technologies": "technology", "vulnerabilities": "vulnerability"}

router = APIRouter()

@router.get("/services")
async def list_services():
    loader = get_intelligence_loader()
    return loader.data.get("services", {})

@router.get("/services/{name}")
async def get_service(name: str):
    loader = get_intelligence_loader()
    entry = loader.get_service(name)
    if not entry:
        raise HTTPException(status_code=404, detail="Service not found")
    return entry

@router.get("/technologies")
async def list_technologies():
    loader = get_intelligence_loader()
    return loader.data.get("technologies", {})

@router.get("/technologies/{name}")
async def get_technology(name: str):
    loader = get_intelligence_loader()
    entry = loader.get_technology(name)
    if not entry:
        raise HTTPException(status_code=404, detail="Technology not found")
    return entry

@router.get("/vulnerabilities")
async def list_vulnerabilities():
    loader = get_intelligence_loader()
    return loader.data.get("vulnerabilities", {})

@router.get("/vulnerabilities/{name}")
async def get_vulnerability(name: str):
    loader = get_intelligence_loader()
    entry = loader.get_vulnerability(name)
    if not entry:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return entry

@router.get("/search")
async def search_intelligence(q: str = Query(..., min_length=1)):
    loader = get_intelligence_loader()
    results = []
    query = q.lower()
    
    for category in ["services", "technologies", "vulnerabilities"]:
        items = loader.data.get(category, {})
        for name, data in items.items():
            if query in name.lower() or query in str(data.get("description", "")).lower() or query in str(data.get("service", "")).lower() or query in str(data.get("technology", "")).lower() or query in str(data.get("vulnerability_class", "")).lower():
                results.append({
                    "type": _TYPE_LABEL[category],
                    "entry": data
                })
    return results
