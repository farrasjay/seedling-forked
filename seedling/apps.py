import sys
from django.apps import AppConfig


class SeedlingConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'seedling'

    def ready(self):
            if 'test' in sys.argv or 'testserver' in sys.argv:
                import seedling.tests