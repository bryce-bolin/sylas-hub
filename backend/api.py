"""HTTP routes for the local, single-user Sylas Hub API."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status

from .database import InvalidRecordError, RecordConflictError, RecordNotFoundError
from .models import (
    AssistantAnswer,
    AssistantQuestion,
    Connection,
    ConnectionCreate,
    ConnectionSyncResult,
    DashboardResponse,
    DashboardTask,
    EventCreate,
    EventUpdate,
    HealthResponse,
    Profile,
    ProfileUpdate,
    ReadinessResponse,
    ScheduleEvent,
    ScheduleEventPage,
    TaskCreate,
    TaskUpdate,
)
from .services import DashboardService, SyncFailedError


router = APIRouter(prefix="/api")
PositiveId = Annotated[int, Path(gt=0, le=9_223_372_036_854_775_807)]


def get_dashboard_service(request: Request) -> DashboardService:
    return request.app.state.dashboard_service


def not_found(error: RecordNotFoundError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error))


def conflict(error: RecordConflictError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error))


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Process liveness; does not claim dependencies are usable."""

    return HealthResponse()


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse}},
)
def readiness(
    response: Response,
    service: DashboardService = Depends(get_dashboard_service),
) -> ReadinessResponse:
    if service.database.ready():
        return ReadinessResponse(status="ready", database="ok")
    response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return ReadinessResponse(status="not_ready", database="error")


@router.get("/dashboard", response_model=DashboardResponse)
def dashboard(
    request: Request,
    service: DashboardService = Depends(get_dashboard_service),
) -> DashboardResponse:
    principal = getattr(request.state, "authenticated_user", None)
    user_id = getattr(principal, "id", 1)
    return service.dashboard(user_id=user_id)


@router.patch("/profile", response_model=Profile)
def update_profile(
    update: ProfileUpdate,
    service: DashboardService = Depends(get_dashboard_service),
) -> Profile:
    return service.update_profile(update)


@router.post("/tasks", response_model=DashboardTask, status_code=status.HTTP_201_CREATED)
def create_task(
    create: TaskCreate,
    service: DashboardService = Depends(get_dashboard_service),
) -> DashboardTask:
    return service.create_task(create)


@router.patch("/tasks/{task_id}", response_model=DashboardTask)
def update_task(
    task_id: PositiveId,
    update: TaskUpdate,
    service: DashboardService = Depends(get_dashboard_service),
) -> DashboardTask:
    try:
        return service.update_task(task_id, update)
    except RecordNotFoundError as error:
        raise not_found(error) from error


@router.delete("/tasks/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_task(
    task_id: PositiveId,
    service: DashboardService = Depends(get_dashboard_service),
) -> Response:
    try:
        service.delete_task(task_id)
    except RecordNotFoundError as error:
        raise not_found(error) from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/events", response_model=ScheduleEvent, status_code=status.HTTP_201_CREATED)
def create_event(
    create: EventCreate,
    service: DashboardService = Depends(get_dashboard_service),
) -> ScheduleEvent:
    return service.create_event(create)


@router.patch("/events/{event_id}", response_model=ScheduleEvent)
def update_event(
    event_id: PositiveId,
    update: EventUpdate,
    service: DashboardService = Depends(get_dashboard_service),
) -> ScheduleEvent:
    try:
        return service.update_event(event_id, update)
    except RecordNotFoundError as error:
        raise not_found(error) from error
    except RecordConflictError as error:
        raise conflict(error) from error
    except InvalidRecordError as error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(error)) from error


@router.delete("/events/{event_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_event(
    event_id: PositiveId,
    service: DashboardService = Depends(get_dashboard_service),
) -> Response:
    try:
        service.delete_event(event_id)
    except RecordNotFoundError as error:
        raise not_found(error) from error
    except RecordConflictError as error:
        raise conflict(error) from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/connections", response_model=Connection, status_code=status.HTTP_201_CREATED)
def create_connection(
    create: ConnectionCreate,
    service: DashboardService = Depends(get_dashboard_service),
) -> Connection:
    try:
        return service.create_connection(create)
    except RecordConflictError as error:
        raise conflict(error) from error
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(error)) from error


@router.delete("/connections/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_connection(
    connection_id: PositiveId,
    service: DashboardService = Depends(get_dashboard_service),
) -> Response:
    try:
        service.delete_connection(connection_id)
    except RecordNotFoundError as error:
        raise not_found(error) from error
    except RecordConflictError as error:
        raise conflict(error) from error
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/connections/{connection_id}/sync", response_model=ConnectionSyncResult)
def sync_connection(
    connection_id: PositiveId,
    service: DashboardService = Depends(get_dashboard_service),
) -> ConnectionSyncResult:
    try:
        return service.sync_connection(connection_id)
    except RecordNotFoundError as error:
        raise not_found(error) from error
    except RecordConflictError as error:
        raise conflict(error) from error
    except SyncFailedError as error:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error)) from error


@router.get("/events", response_model=ScheduleEventPage)
def list_schedule_events(
    offset: Annotated[int, Query(ge=0, le=9_223_372_036_854_775_807)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 500,
    service: DashboardService = Depends(get_dashboard_service),
) -> ScheduleEventPage:
    """Page through the current and future schedule without losing records after 500."""

    return service.schedule_events(offset=offset, limit=limit)


@router.post("/assistant/ask", response_model=AssistantAnswer, response_model_exclude_none=True)
def ask_assistant(
    question: AssistantQuestion,
    service: DashboardService = Depends(get_dashboard_service),
) -> AssistantAnswer:
    return service.answer(question)
