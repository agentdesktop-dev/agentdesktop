ARG BASE_IMAGE
FROM ${BASE_IMAGE}
# The release binary is one self-contained file, the install most users have.
ARG OMP_VERSION=19.4.1
ARG OMP_SHA256_AMD64=475506912c5973958ceafb8ccfb1a52ef0208a46eb37daf74b726d7faad0a9cc
ARG OMP_SHA256_ARM64=6bedfa2586156e7afdea5885c994b4f46e9b60369cb044c67d7bdca8e36af320
RUN groupadd --system agentdesktop \
    && useradd --create-home --user-group --groups agentdesktop tester \
    && case "$(uname -m)" in \
        x86_64) asset=omp-linux-x64; sha="${OMP_SHA256_AMD64}" ;; \
        aarch64) asset=omp-linux-arm64; sha="${OMP_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/can1357/oh-my-pi/releases/download/v${OMP_VERSION}/${asset}" -o /usr/local/bin/omp \
    && echo "${sha}  /usr/local/bin/omp" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/omp \
    && mkdir -p /run/user/1000 && chown tester:tester /run/user/1000
ENV HOME=/home/tester \
    XDG_RUNTIME_DIR=/run/user/1000
WORKDIR /home/tester
CMD ["sleep", "infinity"]
