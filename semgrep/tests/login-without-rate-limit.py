from fastapi import FastAPI

app = FastAPI()


# ruleid: appsec-lab.login-without-rate-limit
@app.post("/auth/login")
def login(body):
    return {}


# ok: appsec-lab.login-without-rate-limit
@app.post("/notes")
def create_note(body):
    return {}
