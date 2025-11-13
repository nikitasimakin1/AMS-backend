from fastapi import APIRouter, HTTPException, status, Depends
from fastapi.security import OAuth2PasswordRequestForm
from jose import jwt
from passlib.context import CryptContext
from datetime import datetime, timedelta

# Настройки
SECRET_KEY = "your_secret_key_here"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
router = APIRouter()

# Пример пользователя (в будущем заменить на БД)
fake_users_db = {
    "user@example.com": {
        "email": "user@example.com",
        # хэш для "password123" заранее сгенерирован отдельно!
        "hashed_password": "$2b$12$x3POpyXCB7veYLi7Vh8/c.3M49DC06WPzETlXS2sn71kGJWLs7IMO"
    }
}


def verify_password(plain_password, hashed_password):
    print(f"verify_password: {plain_password} (len={len(plain_password)})")
    return pwd_context.verify(plain_password, hashed_password)


def authenticate_user(email: str, password: str):
    user = fake_users_db.get(email)
    return user



def create_access_token(data: dict, expires_delta: timedelta):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


@router.post("/token")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    # Ограничение длины пароля
    if len(form_data.password) > 20:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Пароль не должен превышать 20 символов"
        )
    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password"
        )
    access_token = create_access_token(
        data={"sub": user["email"]},
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    return {"access_token": access_token, "token_type": "bearer"}
