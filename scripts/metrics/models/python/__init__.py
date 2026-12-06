from pydantic import BaseModel
from typing import Optional
from models.python.unittest import Metrics as UnittestMetrics
from models.python.native_library import Metrics as NativeLibraryMetric
from models.python.import_cost import Metrics as ImportCostMetrics

class Metrics(BaseModel):
    unittest: Optional[UnittestMetrics] = None
    native_library: Optional[NativeLibraryMetric] = None
    import_cost: Optional[ImportCostMetrics] = None
