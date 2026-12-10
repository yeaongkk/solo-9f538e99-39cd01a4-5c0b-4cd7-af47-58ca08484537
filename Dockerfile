# syntax=docker/dockerfile:1
FROM gcc:12-bookworm AS build
WORKDIR /src
COPY lib/ lib/
COPY bench/ bench/
COPY Makefile .
RUN make OUT=/out

FROM python:3.11-slim-bookworm
WORKDIR /app
COPY --from=build /out/liblvdt.so /app/build/liblvdt.so
COPY --from=build /out/lvdt_worker /app/build/lvdt_worker
COPY desk/ /app/desk/
RUN mkdir -p /app/data
ENV PYTHONUNBUFFERED=1 \
    DESK_HOST=0.0.0.0 \
    DESK_PORT=8080
EXPOSE 8080
VOLUME ["/app/data"]
CMD ["python3", "-I", "/app/desk/server.py"]
