from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from app.config import settings

# No SQL echo and no bound parameters in errors: they hold targets and stored
# scanner output (audit AS-11).
engine = create_async_engine(settings.DATABASE_URL, hide_parameters=True)
AsyncSessionLocal = sessionmaker(
    engine, class_=AsyncSession, expire_on_commit=False
)

async def get_db():
    async with AsyncSessionLocal() as session:
        yield session
