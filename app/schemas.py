
from pydantic import BaseModel,EmailStr,Field

class PasswordLoginRequest(BaseModel):
    email: Emailstr
    password: str = Field(...,min_length=4)


class SendOtpRequest(BaseModel):
    mobile: str = Field(pattern=r"^\+91[6-9]\d{9}$")

class VerifyOtpRequest(BaseModel):
    mobile : str = Field(pattern=r"^\+91[6-9]\d{9}$")
    otp : str=Field(min_length=6,max_length=6,pattern=r"^\d{6}$")

class TokenResponse(BaseModel):
    access_token:str
    token_type : str = "bearer"

class MessageResponse(BaseModel):
    message:str 

