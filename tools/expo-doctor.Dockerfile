ARG NODE_IMAGE
FROM ${NODE_IMAGE}
ARG DOCTOR_VERSION
ARG DOCTOR_SDK_VERSION
RUN test -n "$DOCTOR_VERSION" && npm install --global --ignore-scripts --no-audit --no-fund "expo-doctor@${DOCTOR_VERSION}"
RUN if [ -n "$DOCTOR_SDK_VERSION" ]; then npm install --prefix /opt/appsec-sdk --legacy-peer-deps --ignore-scripts --no-audit --no-fund "expo@${DOCTOR_SDK_VERSION}" && ln -s /opt/appsec-sdk/node_modules /node_modules; fi && npm cache clean --force
USER 1000:1000
ENTRYPOINT ["expo-doctor"]
