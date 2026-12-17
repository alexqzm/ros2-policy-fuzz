# Образ для экспериментов: ROS 2 (по умолчанию Jazzy), три rmw с поддержкой безопасности.
# Другие дистрибутивы: scripts/build_image.sh kilted | lyrical (версии ниже по rosdistro).
#
# Fast DDS и sros2 берутся из официального образа ros:jazzy-ros-base.
# Cyclone DDS, rmw_cyclonedds_cpp и rmw_zenoh (с zenoh_security_tools)
# собираются из исходников по тегам выпусков Jazzy. Так образ собирается и там,
# где закрыт доступ к packages.ros.org (версии совпадают с бинарными пакетами).
#
# Сборка: scripts/build_image.sh (подставляет прокси и CA, если они есть).
ARG ROS_DISTRO=jazzy
FROM ros:${ROS_DISTRO}-ros-base
ARG ROS_DISTRO=jazzy

ARG CYCLONEDDS_TAG=0.10.5
ARG RMW_CYCLONEDDS_TAG=2.2.4
ARG RMW_ZENOH_TAG=0.2.13
ARG RUST_TOOLCHAIN=1.85.0
ARG AMENT_CMAKE_TAG=2.5.7

# Необязательный дополнительный корневой сертификат (корпоративный прокси).
COPY extra-ca.crt /usr/local/share/ca-certificates/extra-ca.crt
RUN update-ca-certificates >/dev/null 2>&1 || true
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    CARGO_HTTP_CAINFO=/etc/ssl/certs/ca-certificates.crt \
    GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt

RUN (apt-get update || true) \
 && apt-get install -y --no-install-recommends libssl-dev nlohmann-json3-dev \
      curl git ca-certificates python3-pytest \
 && rm -rf /var/lib/apt/lists/*

RUN curl -sSf https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init -o /tmp/rustup-init \
 && chmod +x /tmp/rustup-init \
 && /tmp/rustup-init -y --profile minimal --default-toolchain ${RUST_TOOLCHAIN} \
 && rm /tmp/rustup-init
ENV PATH=/root/.cargo/bin:${PATH}

WORKDIR /opt/rmw_ws
RUN mkdir src \
 && git clone -q --depth 1 -b ${CYCLONEDDS_TAG} https://github.com/eclipse-cyclonedds/cyclonedds src/cyclonedds \
 && git clone -q --depth 1 -b ${RMW_CYCLONEDDS_TAG} https://github.com/ros2/rmw_cyclonedds src/rmw_cyclonedds \
 && git clone -q --depth 1 -b ${RMW_ZENOH_TAG} https://github.com/ros2/rmw_zenoh src/rmw_zenoh \
 && git clone -q --depth 1 -b ${AMENT_CMAKE_TAG} https://github.com/ament/ament_cmake src/ament_cmake \
 && find src/ament_cmake -mindepth 1 -maxdepth 1 -type d ! -name ament_cmake_vendor_package -exec touch {}/COLCON_IGNORE \; \
 && touch src/rmw_zenoh/test_rmw_zenoh_cpp/COLCON_IGNORE

RUN . /opt/ros/${ROS_DISTRO}/setup.sh \
 && colcon build --merge-install --install-base /opt/rmw \
      --cmake-args -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
                   -DENABLE_SECURITY=ON -DENABLE_SHM=OFF -DBUILD_IDLC=ON \
 && rm -rf build log

RUN echo ". /opt/ros/${ROS_DISTRO}/setup.sh && . /opt/rmw/setup.sh" > /etc/profile.d/rpf.sh
WORKDIR /work
