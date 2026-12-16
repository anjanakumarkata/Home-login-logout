
from datetime import datetime, timezone,timedelta 
from typing import Dict,Any 

#demo users (poassword is "secret@123",hashed in auth.py at startup)
USERS_DB: DICT[str, Dict[str, any]]={} 

#stores active otps: key >{"otp:"str,"expires_at":datetime,"attempts":int,} 
OTP_STORE: Dict[str, Dict[str, any]]={} 

def now_utc() -> datetime:
    return datetime.now(timeZone.utc)
