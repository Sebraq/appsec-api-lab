"""Convierte un Dockerfile en un JSON simple para evaluarlo con OPA.
Uso: python scripts/dockerfile_to_json.py Dockerfile > input.json"""
import json
import re
import sys

text = open(sys.argv[1]).read().replace("\\\n", " ")
out = {"base_image": "", "base_tag": "", "base_digest": "", "user": "", "healthcheck": False, "env": {}, "expose": []}

for raw in text.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    instr, _, rest = line.partition(" ")
    instr, rest = instr.upper(), rest.strip()
    if instr == "FROM":
        ref = rest.split()[0]
        ref, _, digest = ref.partition("@")
        image, _, tag = ref.rpartition(":") if ":" in ref.split("/")[-1] else (ref, "", "")
        out.update(base_image=image, base_tag=tag, base_digest=digest)
    elif instr == "USER":
        out["user"] = rest.split(":")[0]
    elif instr == "HEALTHCHECK":
        out["healthcheck"] = not rest.upper().startswith("NONE")
    elif instr == "EXPOSE":
        out["expose"] += [int(p.split("/")[0]) for p in rest.split()]
    elif instr == "ENV":
        pairs = re.findall(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\S*)', rest)
        if not pairs and " " in rest:
            k, _, v = rest.partition(" ")
            pairs = [(k, v)]
        for k, v in pairs:
            out["env"][k] = v.strip('"')
print(json.dumps(out, indent=2))
