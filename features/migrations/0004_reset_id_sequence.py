from django.core.management.color import no_style
from django.db import migrations


def move_sequence_past_existing_rows(apps, schema_editor):
    # Before multi-tenancy the single settings row was saved with id=1 set by hand, which never
    # advances the database's id counter, so the first new tenant would collide with it.
    connection = schema_editor.connection
    models = [apps.get_model("features", "SiteFeatures")]
    with connection.cursor() as cursor:
        for sql in connection.ops.sequence_reset_sql(no_style(), models):
            cursor.execute(sql)


class Migration(migrations.Migration):
    dependencies = [("features", "0003_tenant_required")]

    operations = [migrations.RunPython(move_sequence_past_existing_rows, migrations.RunPython.noop)]
