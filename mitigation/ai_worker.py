
import json
import threading

from copy import deepcopy
from queue import Queue, Full
from collections import OrderedDict

from mitigation.gemini_engine import GeminiMitigationEngine
from mitigation.decision_repository import DecisionRepository

class AIMitigationWorker:

    def __init__(
        self,
        max_queue_size=100,
        max_completed=1000,
        engine=None,
        repository=None
    ):

        self.engine = (
            engine if engine is not None
            else GeminiMitigationEngine()
        )

        self.repository = (
            repository if repository is not None
            else DecisionRepository()
        )

        self.queue = Queue(maxsize=max_queue_size)

        self.pending = set()
        self.completed = OrderedDict()

        self.max_completed = max_completed

        self.lock = threading.Lock()

        self.worker = threading.Thread(
            target=self._process,
            daemon=True,
            name="AI-Mitigation-Worker"
        )

        self.worker.start()

        print("[AI WORKER] Background worker started")

    def submit(self, context):

        incident_id = context.get("incident_id")

        if incident_id is None:
            return False

        with self.lock:

            if (
                incident_id in self.pending
                or incident_id in self.completed
            ):
                return False

            self.pending.add(incident_id)

            try:

                self.queue.put_nowait(
                    deepcopy(context)
                )

            except Full:

                self.pending.discard(incident_id)

                print(
                    "[AI WORKER] Queue full. "
                    "AI analysis not scheduled."
                )

                return False

        print(
            f"[AI WORKER] Incident {incident_id} queued"
        )

        return True

    def _process(self):

        while True:

            context = self.queue.get()

            incident_id = context["incident_id"]

            try:

                result = self.engine.recommend(context)
                decision_id = self.repository.save_decision(
                    context,
                    result
                )

                result["decision_id"] = decision_id
                result["database_saved"] = decision_id is not None
                with self.lock:

                    self.completed[incident_id] = result

                    while (
                        len(self.completed)
                        > self.max_completed
                    ):
                        self.completed.popitem(last=False)

                print(
                    f"\n[AI WORKER] Incident "
                    f"{incident_id} processed"
                )

                print(json.dumps(result, indent=4))

            except Exception as error:

                print(
                    "[AI WORKER] Processing error:",
                    type(error).__name__
                )

            finally:

                with self.lock:
                    self.pending.discard(incident_id)

                self.queue.task_done()

    def get_result(self, incident_id):

        with self.lock:

            return deepcopy(
                self.completed.get(incident_id)
            )
