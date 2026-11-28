# syntax=docker/dockerfile:1

ARG PYTHON_VERSION=3.14

FROM python:${PYTHON_VERSION}-slim AS package

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --upgrade pip \
    && python -m pip install ".[test]"

CMD ["python", "-c", "import control_plane_kit_interpreters; print('control-plane-kit-interpreters ready')"]

FROM package AS secret-reader-test

USER 10006:10008

FROM package AS test

# Real gateway verification and health relay use this immutable owner package.
# Do not resolve Servers' old Interpreter pin over the candidate under test.
# Its imported Core/crypto/FastAPI/uvicorn dependencies come from .[test].
RUN python -m pip install --no-deps \
    "control-plane-kit-servers @ https://github.com/OpenJ92/control-plane-kit-servers/archive/9921911d3939855a4f7c1989acdf7683fc8961da.zip"

COPY tests ./tests
COPY source_tests ./source_tests

CMD ["python", "-m", "unittest", "discover", "-s", "tests", "-v"]

# One dependency selection for package tests, clean import and the SDK controller.
FROM test AS test-local-core
COPY --from=cpk-selected-core /pyproject.toml /README.md /tmp/control-plane-kit-core/
COPY --from=cpk-selected-core /src /tmp/control-plane-kit-core/src
COPY --from=cpk-selected-core /tests /tmp/control-plane-kit-core/tests
RUN python -m pip install --no-deps /tmp/control-plane-kit-core

# Preserve the ordinary pinned test image for an unqualified Docker build.
FROM test AS default-test
