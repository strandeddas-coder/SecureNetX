from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from datetime import datetime, timedelta
from database import get_db, log_audit
from scanner.scan_manager import start_scan_async

scheduler = BackgroundScheduler()

def scheduled_job_runner(schedule_id):
    """
    Executes a scheduled scan job when triggered by APScheduler.
    """
    conn = get_db()
    cursor = conn.cursor()
    sched = cursor.execute("SELECT * FROM schedules WHERE id = ? AND is_active = 1", (schedule_id,)).fetchone()

    if not sched:
        conn.close()
        return

    target = sched['target']
    profile = sched['profile']
    user = sched['created_by']
    notify_email = sched['notify_email']

    # Update last_run
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("UPDATE schedules SET last_run = ? WHERE id = ?", (now_str, schedule_id))
    conn.commit()
    conn.close()

    print(f"[Scheduler] Triggering recurring scan for Schedule #{schedule_id} -> Target: {target}")
    start_scan_async(target, profile=profile, user=user, scan_type="scheduled", notify_email=notify_email)

def add_schedule_to_engine(schedule_id, schedule_type, interval_hours=24):
    """
    Registers or updates a job in the APScheduler instance.
    """
    job_id = f"sched_job_{schedule_id}"
    try:
        scheduler.remove_job(job_id)
    except Exception:
        pass

    hours = interval_hours
    if schedule_type == 'daily':
        hours = 24
    elif schedule_type == 'weekly':
        hours = 168
    elif schedule_type == 'monthly':
        hours = 720
    elif schedule_type == 'interval':
        hours = max(1, interval_hours)

    scheduler.add_job(
        scheduled_job_runner,
        trigger=IntervalTrigger(hours=hours),
        args=[schedule_id],
        id=job_id,
        name=f"Recurring Scan #{schedule_id}",
        replace_existing=True
    )

def remove_schedule_from_engine(schedule_id):
    job_id = f"sched_job_{schedule_id}"
    try:
        scheduler.remove_job(job_id)
    except Exception:
        pass

def load_schedules():
    """
    Loads all active schedules from the database into APScheduler.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        schedules = cursor.execute("SELECT * FROM schedules WHERE is_active = 1").fetchall()
        for s in schedules:
            add_schedule_to_engine(s['id'], s['schedule_type'], s['interval_hours'])
        conn.close()
        print(f"[Scheduler] Loaded {len(schedules)} active schedules into engine.")
    except Exception as e:
        print(f"[Scheduler Load Error] {e}")

def init_scheduler():
    if not scheduler.running:
        scheduler.start()
        load_schedules()
