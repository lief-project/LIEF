from pydantic import BaseModel, Field
from typing import Optional
from models.cpp.coverage import Metrics as CoverageMetrics
from models.cpp.unittest import Metrics as UnittestMetrics
from models.cpp.memory import Metrics as MemoryMetrics

class Metrics(BaseModel):
    unittest: Optional[UnittestMetrics] = None
    memory: Optional[MemoryMetrics] = None
    coverage: dict[str, CoverageMetrics] = Field(default_factory=dict)
