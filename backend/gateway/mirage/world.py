"""Per-session fake world: generated ONCE at diversion, stored in sessions.world_json."""
import asyncio
import copy
import json
import logging
import random

from .. import llm, sessions
from ..config import settings
from . import offline_data, prompts

log = logging.getLogger("chakravyuh.mirage.world")
_locks: dict[str, asyncio.Lock] = {}


def reset() -> None:
    _locks.clear()


def _validate(data: dict | None) -> dict | None:
    """Accept LLM world only if it has the right shape; file names are forced to the 4 canonical ones."""
    try:
        emps = data["employees"]
        if not isinstance(emps, list) or len(emps) < 8:
            return None
        employees = []
        for i, e in enumerate(emps[:8], 1):
            employees.append({
                "id": i, "name": str(e["name"])[:60], "email": str(e["email"])[:80],
                "dept": str(e["dept"])[:40], "role": str(e["role"])[:60],
            })
        if not all(e["email"].endswith(("@bharataero.example", "example.in")) for e in employees):
            return None
        titles = {str(f.get("name")): str(f.get("title", ""))[:80] for f in data.get("files", []) if isinstance(f, dict)}
        files = []
        for f in offline_data.WORLD["files"]:
            files.append({**f, "title": titles.get(f["name"]) or f["title"]})
        tables = [str(t)[:30] for t in data.get("fake_db", {}).get("tables", [])][:8] or offline_data.WORLD["fake_db"]["tables"]
        return {"company": settings.COMPANY_NAME, "employees": employees, "files": files, "fake_db": {"tables": tables}}
    except Exception:
        return None


async def get_or_create_world(session_id: str) -> dict:
    existing = sessions.get_world(session_id)
    if existing:
        return existing
    lock = _locks.setdefault(session_id, asyncio.Lock())
    async with lock:
        existing = sessions.get_world(session_id)
        if existing:
            return existing
        data = None
        if settings.llm_enabled_for("mirage"):
            data = await llm.generate_json(
                prompts.WORLD_SYSTEM, prompts.WORLD_USER.format(company=settings.COMPANY_NAME), "",
                settings.LLM_TIMEOUT_SECONDS,
            )
        world = _validate(data)
        if world is None:
            if data is not None:
                log.warning("LLM world failed validation, using offline world")
            world = random_world(session_id)
        sessions.save_world(session_id, world)
        log.info("world created for %s (%d employees)", session_id[:8], len(world["employees"]))
        return world


def random_world(session_id: str) -> dict:
    """Offline world, different for every attacker but stable within one session (seeded by session id)."""
    rng = random.Random(session_id)
    firsts = rng.sample(offline_data.FIRST_NAMES, 8)
    lasts = rng.sample(offline_data.SURNAMES, 8)
    jobs = rng.sample(offline_data.JOBS, 8)
    employees = []
    for i, (first, last, (dept, role)) in enumerate(zip(firsts, lasts, jobs), 1):
        employees.append({"id": i, "name": f"{first} {last}",
                          "email": f"{first.lower()}.{last.lower()}@bharataero.example", "dept": dept, "role": role})
    world = copy.deepcopy(offline_data.WORLD)
    world["company"] = settings.COMPANY_NAME
    world["employees"] = employees
    world["admin"] = {"last_login_days": rng.randint(1, 9),
                      "last_login_ip": f"10.20.{rng.randint(1, 40)}.{rng.randint(2, 250)}"}
    return world


def world_json(world: dict) -> str:
    return json.dumps(world, ensure_ascii=False)
