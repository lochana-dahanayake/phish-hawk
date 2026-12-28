# Phish-Hawk as one container: the web app answers the internet, and the engine is only reachable from inside.
# Tuned for a very small server (512 MB of memory).

FROM maven:3.9-eclipse-temurin-21 AS web
WORKDIR /src
COPY web/pom.xml ./
RUN mvn -q -B dependency:go-offline
COPY web/src/main ./src/main
RUN mvn -q -B package -DskipTests && java -Djarmode=tools -jar target/phish-hawk-web-*.jar extract --destination /web \
    && mv /web/phish-hawk-web-*.jar /web/app.jar

# Downloads and checks the models, and turns the link model into plain arrays so scikit-learn can stay behind.
FROM python:3.11-slim AS models
WORKDIR /engine
COPY engine/requirements.txt ./
RUN pip install -q --no-cache-dir -r requirements.txt
COPY engine/download_models.py ./
RUN python download_models.py
COPY engine/phishhawk ./phishhawk
COPY engine/train ./train
RUN python train/export_url.py && rm models/url_model.joblib

FROM python:3.11-slim
COPY --from=eclipse-temurin:21-jre /opt/java/openjdk /opt/java
ENV PATH=/opt/java/bin:$PATH
WORKDIR /app/engine
COPY engine/requirements.txt ./
RUN grep -vE "^(scikit-learn|joblib)" requirements.txt > small.txt && pip install -q --no-cache-dir -r small.txt
COPY engine/api.py ./
COPY engine/phishhawk ./phishhawk
COPY --from=models /engine/models ./models
RUN python -m compileall -q api.py phishhawk && useradd --system phishhawk && mkdir -p data/cache && chown phishhawk data/cache
COPY --from=web /web /app/web
COPY deploy/start.sh /app/start.sh

ENV JAVA_OPTS="-Xmx112m -Xss512k -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -XX:ReservedCodeCacheSize=32m -XX:+ExitOnOutOfMemoryError" \
    MALLOC_ARENA_MAX=2 \
    PHISHHAWK_LOW_MEMORY=1 \
    PHISHHAWK_THREADS=1 \
    PHISHHAWK_AI_READTIMEOUT=90s \
    PHISHHAWK_MAXPARALLEL=1 \
    PHISHHAWK_REQUESTSPERMINUTE=10 \
    SERVER_TOMCAT_THREADS_MAX=20
# Remember the loaded classes, which makes Java start much faster.
RUN java $JAVA_OPTS -XX:ArchiveClassesAtExit=/app/web/app.jsa -Dspring.context.exit=onRefresh -jar /app/web/app.jar > /dev/null
USER phishhawk
EXPOSE 8080
CMD ["bash", "/app/start.sh"]
