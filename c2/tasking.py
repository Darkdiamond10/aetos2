"""
AETOS C2 — Task Management Engine
───────────────────────────────────
Manages task creation, assignment, and lifecycle for agents.
"""

from datetime import datetime, timezone, timedelta
from typing import List, Optional
import uuid

from sqlalchemy import select, update, and_
from sqlalchemy.ext.asyncio import AsyncSession

from models import Agent, Task, TaskType, TaskStatus, AgentStatus
import config


class TaskManager:
    """Manages the task queue and agent tasking operations."""

    async def create_task(
        self,
        db: AsyncSession,
        agent_id: str,
        task_type: TaskType,
        parameters: dict = None,
        issued_by: str = "operator",
        expires_in_seconds: int = 3600,
    ) -> Task:
        """
        Create a new task for a specific agent.
        
        Args:
            db: Database session
            agent_id: Target agent ID
            task_type: Type of task to create
            parameters: Task-specific parameters
            issued_by: Who created this task
            expires_in_seconds: Task expiration time
            
        Returns:
            The created Task object
        """
        task = Task(
            id=str(uuid.uuid4()),
            agent_id=agent_id,
            task_type=task_type,
            status=TaskStatus.PENDING,
            parameters=parameters or {},
            issued_by=issued_by,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=expires_in_seconds),
        )

        db.add(task)
        await db.commit()
        await db.refresh(task)
        return task

    async def create_broadcast_task(
        self,
        db: AsyncSession,
        task_type: TaskType,
        parameters: dict = None,
        target_status: AgentStatus = AgentStatus.ACTIVE,
        campaign_id: str = None,
        issued_by: str = "operator",
    ) -> List[Task]:
        """
        Create the same task for all agents matching criteria.
        
        Args:
            db: Database session
            task_type: Type of task
            parameters: Task parameters
            target_status: Only target agents in this status
            campaign_id: Optional campaign filter
            issued_by: Task creator
            
        Returns:
            List of created Task objects
        """
        # Build agent query
        query = select(Agent).where(Agent.status == target_status)
        if campaign_id:
            query = query.where(Agent.campaign_id == campaign_id)

        result = await db.execute(query)
        agents = result.scalars().all()

        tasks = []
        for agent in agents:
            task = Task(
                id=str(uuid.uuid4()),
                agent_id=agent.id,
                task_type=task_type,
                status=TaskStatus.PENDING,
                parameters=parameters or {},
                issued_by=issued_by,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
            db.add(task)
            tasks.append(task)

        await db.commit()
        return tasks

    async def get_pending_tasks(
        self,
        db: AsyncSession,
        agent_id: str,
        limit: int = 10,
    ) -> List[Task]:
        """
        Get pending tasks for an agent (called during agent check-in).
        Marks retrieved tasks as DELIVERED.
        """
        now = datetime.now(timezone.utc)

        # Get pending, non-expired tasks
        query = (
            select(Task)
            .where(
                and_(
                    Task.agent_id == agent_id,
                    Task.status == TaskStatus.PENDING,
                    (Task.expires_at > now) | (Task.expires_at.is_(None)),
                )
            )
            .order_by(Task.created_at.asc())
            .limit(limit)
        )

        result = await db.execute(query)
        tasks = result.scalars().all()

        # Mark as delivered
        for task in tasks:
            task.status = TaskStatus.DELIVERED
            task.delivered_at = now

        await db.commit()
        return tasks

    async def update_task_status(
        self,
        db: AsyncSession,
        task_id: str,
        status: TaskStatus,
        result_text: str = None,
        error_text: str = None,
    ) -> Optional[Task]:
        """Update the status of a task (called when agent reports back)."""
        query = select(Task).where(Task.id == task_id)
        result = await db.execute(query)
        task = result.scalar_one_or_none()

        if not task:
            return None

        task.status = status
        if result_text:
            task.result = result_text
        if error_text:
            task.error = error_text
        if status in (TaskStatus.COMPLETED, TaskStatus.FAILED):
            task.completed_at = datetime.now(timezone.utc)

        await db.commit()
        await db.refresh(task)
        return task

    async def expire_old_tasks(self, db: AsyncSession) -> int:
        """
        Expire tasks that have passed their expiration time.
        Returns the number of tasks expired.
        """
        now = datetime.now(timezone.utc)
        stmt = (
            update(Task)
            .where(
                and_(
                    Task.status.in_([TaskStatus.PENDING, TaskStatus.DELIVERED]),
                    Task.expires_at < now,
                    Task.expires_at.isnot(None),
                )
            )
            .values(status=TaskStatus.EXPIRED)
        )

        result = await db.execute(stmt)
        await db.commit()
        return result.rowcount

    async def get_task_summary(self, db: AsyncSession) -> dict:
        """Get a summary of task statuses for the dashboard."""
        from sqlalchemy import func
        
        query = (
            select(Task.status, func.count(Task.id))
            .group_by(Task.status)
        )
        result = await db.execute(query)
        
        summary = {status.value: 0 for status in TaskStatus}
        for status, count in result.all():
            summary[status.value if hasattr(status, 'value') else status] = count
        
        return summary

    async def get_agent_task_history(
        self,
        db: AsyncSession,
        agent_id: str,
        limit: int = 50,
    ) -> List[Task]:
        """Get task history for a specific agent."""
        query = (
            select(Task)
            .where(Task.agent_id == agent_id)
            .order_by(Task.created_at.desc())
            .limit(limit)
        )

        result = await db.execute(query)
        return result.scalars().all()


# ─── Convenience Functions ──────────────────────────────────────────────────────

def build_mining_params(
    pool: str = None,
    wallet: str = None,
    max_cpu: int = None,
) -> dict:
    """Build START_MINING task parameters, merging with defaults."""
    params = dict(config.DEFAULT_MINING_CONFIG)
    if pool:
        params["pool"] = pool
    if wallet:
        params["wallet"] = wallet
    if max_cpu is not None:
        params["max_cpu_usage"] = max_cpu
    return params


def build_sleep_params(duration_seconds: int) -> dict:
    """Build SLEEP task parameters."""
    return {
        "duration": duration_seconds,
        "jitter": min(duration_seconds // 10, 300),  # 10% jitter, max 5 min
    }


def build_execute_params(command: str, timeout: int = 60) -> dict:
    """Build EXECUTE task parameters."""
    return {
        "command": command,
        "timeout": timeout,
        "capture_output": True,
    }
