"""数据库基础设施：声明式基类、引擎构建（SQLite WAL）、建表与会话依赖。

设计要点
--------
* ``Base`` 使用 SQLAlchemy 2.0 的 ``DeclarativeBase`` 风格。
* ``create_db_engine`` 针对 SQLite 自动启用：
  ``check_same_thread=False`` + ``PRAGMA journal_mode=WAL`` +
  ``PRAGMA synchronous=NORMAL`` + ``PRAGMA foreign_keys=ON``。
* ``init_db`` 先导入 ORM 模块完成映射器注册，再 ``create_all``。
* ``get_db`` 是 FastAPI 依赖注入生成器，yield 一个 ``Session``。
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings

# 每次新建 SQLite 连接时执行的 PRAGMA（连接级设置，必须逐连接下发）
_SQLITE_PRAGMAS: tuple[str, ...] = (
    "PRAGMA journal_mode=WAL;",
    "PRAGMA synchronous=NORMAL;",
    "PRAGMA foreign_keys=ON;",
    "PRAGMA busy_timeout=5000;",
)


class Base(DeclarativeBase):
    """所有 ORM 映射类的声明式基类。"""


def _is_sqlite(database_url: str) -> bool:
    return database_url.startswith("sqlite")


def _is_sqlite_memory(database_url: str) -> bool:
    """内存库（``sqlite://`` 或 ``:memory:``）需要 StaticPool 才能共享同一份数据。"""
    return _is_sqlite(database_url) and (
        ":memory:" in database_url or database_url in {"sqlite://", "sqlite:///"}
    )


def _apply_sqlite_pragmas(dbapi_connection: Any, connection_record: Any) -> None:
    """在每个新建的 SQLite 连接上启用 WAL / NORMAL / 外键约束。"""
    cursor = dbapi_connection.cursor()
    try:
        for pragma in _SQLITE_PRAGMAS:
            cursor.execute(pragma)
    finally:
        cursor.close()


def create_db_engine(database_url: str) -> Engine:
    """按连接串创建引擎；SQLite 自动套用 WAL 等 PRAGMA 与线程/池参数。"""
    if not _is_sqlite(database_url):
        return create_engine(database_url, pool_pre_ping=True)

    connect_args: dict[str, Any] = {"check_same_thread": False}
    engine_kwargs: dict[str, Any] = {"connect_args": connect_args}
    if _is_sqlite_memory(database_url):
        engine_kwargs["poolclass"] = StaticPool

    engine = create_engine(database_url, **engine_kwargs)
    event.listen(engine, "connect", _apply_sqlite_pragmas)
    return engine


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    """返回进程级默认引擎（首次调用时按当前配置惰性创建）。"""
    global _engine
    if _engine is None:
        _engine = create_db_engine(get_settings().database_url)
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """返回绑定默认引擎的 sessionmaker。"""
    global _session_factory
    if _session_factory is None:
        _session_factory = sessionmaker(
            bind=get_engine(),
            autoflush=False,
            expire_on_commit=False,
            class_=Session,
        )
    return _session_factory


def set_engine(engine: Engine | None) -> None:
    """替换默认引擎（并重置会话工厂），供测试或运行期切换数据库使用。"""
    global _engine, _session_factory
    _engine = engine
    _session_factory = None


def reset_engine() -> None:
    """释放并清空缓存的默认引擎与会话工厂。"""
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None


def init_db(engine: Engine | None = None) -> None:
    """导入 ORM 映射并建表（幂等）。"""
    from app.repositories import orm_models  # noqa: F401  注册所有映射器

    target = engine if engine is not None else get_engine()
    Base.metadata.create_all(bind=target)


def get_db() -> Iterator[Session]:
    """FastAPI 依赖：yield 一个 Session，请求结束后自动关闭。"""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


__all__ = [
    "Base",
    "create_db_engine",
    "get_db",
    "get_engine",
    "get_session_factory",
    "init_db",
    "reset_engine",
    "set_engine",
]
