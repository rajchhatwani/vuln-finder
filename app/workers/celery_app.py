from celery import Celery
from celery.signals import worker_process_init
import whoisit
from app.config import settings
import logging

celery_app = Celery(
    "vendor_cyber_risk",
    backend=settings.REDIS_URL,
    broker=settings.REDIS_URL,
    include=["app.workers.tasks"]
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    task_time_limit=settings.TASK_TIME_LIMIT,
    task_soft_time_limit=settings.TASK_SOFT_TIME_LIMIT,
    worker_prefetch_multiplier=1,
    worker_log_file="/app/logs/celery.log",
    worker_redirect_stdouts_level="INFO"
)

@worker_process_init.connect
def on_worker_init(**kwargs):
    from app.core.logging import setup_logging
    setup_logging()
    whoisit.bootstrap()
    logging.getLogger(__name__).info("Celery worker initialized")