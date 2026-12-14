from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from accounts.models import AuditEvent


class Command(BaseCommand):
    help = "Delete audit events older than the retention period (data-retention policy). Run daily, e.g. as a cron job."

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=365, help="Keep this many days of events (default 365).")

    def handle(self, *args, days, **options):
        cutoff = timezone.now() - timedelta(days=days)
        # QuerySet.delete bypasses the model's append-only guard, which is intended here.
        deleted, _ = AuditEvent.objects.filter(created_at__lt=cutoff).delete()
        self.stdout.write(f"Deleted {deleted} audit event(s) older than {days} days.")
