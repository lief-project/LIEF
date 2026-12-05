from pydantic import BaseModel


class Metrics(BaseModel):
    lines_covered: int = 0
    lines_valid: int = 0
