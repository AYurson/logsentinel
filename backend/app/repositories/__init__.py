"""数据访问层：SQLAlchemy 2.0 ORM 映射与仓储。

本模块刻意不在包初始化时导入 ``orm_models``，避免与 ``app.core.database.init_db``
形成导入环；``init_db`` 会在建表前显式导入以完成映射器注册。
"""

__all__: list[str] = []
