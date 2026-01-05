from sqlalchemy import Column, Integer, String
from .database import Base

class SuspiciousURL(Base):
    __tablename__ = "suspicious_urls"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, unique=True, index=True)
    domain = Column(String)
    score = Column(Integer)
