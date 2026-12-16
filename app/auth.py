from datetime import datetime,timedelta,timezone
import os
import secrets 
from typing import Optional 
import jwt 
from pwdlib import PasswordHash 
from .databse import OTP_STORE,USERS_DB ,now_utc

SECRET_KEY = os.getenv("jwt_secret_key","dev-secret-change-in-production")
ALOGORITHM = os.getenv("jwt_alorithm","hs256")

ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES","60"))

MAX_OTP_ATTEMPTS = 5
LOCOUT_MINUTES = 15 

password_hasher = PasswordHash.recommended()


def send_demo_user() -> None:
    if not USERS_DB:
        USERS_DB["User@example.com"]={
            "id":"usr_101",
            "email":"user@example.com",
            "mobile":"+918779656432",
            "role":"customer",
            "password_hash":password_hasher.hash("secret@123"),
        }



def verify_password(plain_password:str,hashed_password:str) -> bool:
    return password_hasher.verify(plain_password,hashed_password)

def create_access_token(subject:str,role:str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes = ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub":subject,"role":role,"exp":expire}
    return jwt.encode(payload,SECRET_KEY,algorithm=ALOGORITHM)       


def decode_access_token(token:str) -> Optional[dict]:
    try:
        return jwt.decode(token,SECRET_KEY,algorithms=[ALGORITHMS])
    except jwt.PyJWTError:
        return None 

def generate_and_store_otp(mobile:str) -> str:
    code = f"{secrets.randbelow(1000000):06d}"    
    OTP_STORE[mobile] ={
        "otp":code,
        "expires_at":now_utc() + timedelta(minutes=5),
        "attempts":0,
        "locked_until":None,
    }
    print(f"[DEV ONLY] otp for {mobile} :{code}")
    return code 
