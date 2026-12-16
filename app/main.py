from datetime import timedelta 
from fastapi import Depends,FastAPI,HTTPException,status
from fastapi.security import HTTPAuthorizationCredentials,HTTPBearer
from .auth import (
    LOCOUT_MINUTES,
    MAX_OTP_ATTEMPTS,
    create_access_token,
    decode_access_token,
    generate_and_store_otp,
    send_demo_user,
    verify_password,
)

from .databse import OTP_STORE, USERS_DB,now_utc
from .schemas import (
    MessageResponse,
    PasswordLoginRequest,
    SendOtpRequest,
    TokenResponse,
    VerifyOtpRequest,
)

app = FastAPI(title="Simple auth Api")
security = HTTPBearer()


@app.on_event("startup")
def on_startup() -> None:
    send_demo_user()

def get_user_by_mobile(mobile: str) ->dict | None:
    for user in USERS_DB.values()    :
        if user["mobile"] == mobile:
            return user 
    return None 

def get_current_user(credentials:HTTPAuthorizationCredentials = Depends(security)) ->dict:
    payload = decode_access_token(credentials.credentials)   
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code = status.HTTP_401_UNAUTHORIZED,
            detail = "Invalid authentication credential",
        )
    user = USERS_DB.get(payload["sub"])
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="user not found",
        )
    return user

@app.post("/login/password",response_model=TokenResponse)
def login_with_password(data : PasswordLoginRequest)-> TokenResponse:
    user = USERS_DB.get(data.email.lower())
    if not user or not verify_password(data.password,user["password-hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    token = create_access_token(subject=user["email"],role=user["role"])
    return TokenResponse(access_token=token)


@app.post("/otp/send",response_model=MessageResponse)
def send_otp(data:SendOtpRequest)-> MessageResponse:
    user = get_user_by_mobile(data.mobile)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Mobile number not registered",
        )
    existing = OTP_STORE.get(data.mobile)
    if existing and existing["locked until"] and now_utc() < existing["locked_until"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Acoount temporarlily locked due to failed attempts .try again later.",
        )
    generate_and_store_otp(data.mobile)
    return MessageResponse(message = "OTP SENT SUCCESSFULLY")

@app.post("/otp/verify",response_model=TokenResponse)
def verify_otp(data: VerifyOtpRequest)->TokenResponse:
    record = OTP_STORE.get(data.mobile)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No OTP requested",

        )

    current_time = now_utc()
    if record["Locked_until"] and current_time < record["locked_until"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account temporarily locked after {MAX_OTP_ATTEMPTS} failed attempts . try gain in {LOCOUT_MINUTES}."

        )
    if current_time > record["expires_at"]:
        OTP_STORE.pop(data.mobile,None)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST ,
            detail="OTP expires",
        )
    if data.otp != record["otp"]:
        record["attempts"] +=1 
        remaining = MAX_OTP_ATTEMPTS - record["attempts"]
        if remaining <= 0:
            record["locked_until"]= current_time + timedelta(minutes=LOCOUT_MINUTES)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Account temporarily locked after {MAX_OTP_ATTEMPTS} failed attempts.try again in {LOCKOUT_MINUTES} minutes",
                
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid OTP.{remaining} attempts remaining",
        )

    OTP_STORE.pop(data.mobile,None)
    user = get_user_by_mobile(data.mobile)
    token = create_access_token(subject=user["email"],role=["role"])
    return TokenResponse(access_token = token)

@app.get("/me")
def read_current_user(current_user:dict=Depends(get_current_user))->dict:
    return {
        "id":current_user["id"],
        "email":current_user["email"],
        "mobile":current_user["mobile"],
        "role":current_user["role"],
    }





