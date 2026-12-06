from pydantic import BaseModel


class Metrics(BaseModel):
    time: float
    rss: int
    instructions: int | None = None
