FROM maven:3.10.2-eclipse-temurin-25

ENV DEBIAN_FRONTEND noninteractive

RUN apt-get update

# Install trivy
RUN apt-get install -y wget gnupg
RUN wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | tee /usr/share/keyrings/trivy.gpg > /dev/null
RUN echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | tee -a /etc/apt/sources.list.d/trivy.list
RUN apt-get update
RUN apt-get install -y trivy

# Download the Trivy HTML template
RUN mkdir -p /contrib
RUN wget -O /contrib/html.tpl https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/html.tpl

# Install docker-compose

RUN curl -SL https://github.com/docker/compose/releases/download/v2.22.0/docker-compose-linux-x86_64 -o /bin/docker-compose && chmod +x /bin/docker-compose
RUN docker-compose -v

# Install cypress dependencies
RUN apt-get install -y libgtk-3-0t64 libgbm-dev libnotify-dev libnss3 libxss1 libasound2t64 libxtst6 xauth xvfb

# Install gawk
RUN apt-get install -y gawk

# Install zip & unzip
RUN apt-get install -y zip unzip

# Install jmeter
ARG JMETER_VERSION=5.6.3
RUN wget https://downloads.apache.org/jmeter/binaries/apache-jmeter-$JMETER_VERSION.tgz
RUN tar -xzf apache-jmeter-$JMETER_VERSION.tgz
ENV JMETER_HOME /apache-jmeter-$JMETER_VERSION
ENV PATH $PATH:$JMETER_HOME/bin

# Install Node.js
RUN apt-get install -y nodejs npm

# Install cosign & cyclonedx-cli
ARG COSIGN_VERSION=3.1.4
RUN curl -sSfL https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64 -o /usr/local/bin/cosign \
  && chmod +x /usr/local/bin/cosign \
  && cosign version
ARG CYCLONEDX_VERSION=0.33.1
RUN curl -sSfL https://github.com/CycloneDX/cyclonedx-cli/releases/download/v${CYCLONEDX_VERSION}/cyclonedx-linux-x64 -o /usr/local/bin/cyclonedx \
  && chmod +x /usr/local/bin/cyclonedx \
  && cyclonedx --version

# Install syft
ARG SYFT_VERSION=1.57.2
RUN curl -sSfL https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz \
  | tar -xz --no-same-owner -C /usr/local/bin syft \
  && syft version

# Install dtrack
COPY --chmod=755 dependency-track.mjs /usr/local/bin/dependency-track.mjs
RUN ln -s /usr/local/bin/dependency-track.mjs /usr/local/bin/dtrack \
  && echo 'alias dtrack="node /usr/local/bin/dependency-track.mjs"' >> /etc/bash.bashrc

# Downloading gcloud package
RUN curl https://dl.google.com/dl/cloudsdk/release/google-cloud-sdk.tar.gz > /tmp/google-cloud-sdk.tar.gz

# Installing the package
RUN mkdir -p /usr/local/gcloud \
  && tar -C /usr/local/gcloud -xvf /tmp/google-cloud-sdk.tar.gz \
  && /usr/local/gcloud/google-cloud-sdk/install.sh

# Adding the package path to local
ENV PATH $PATH:/usr/local/gcloud/google-cloud-sdk/bin

RUN gcloud components install kubectl

ENV USE_GKE_GCLOUD_AUTH_PLUGIN True
RUN gcloud components install gke-gcloud-auth-plugin

RUN curl -s "https://raw.githubusercontent.com/kubernetes-sigs/kustomize/master/hack/install_kustomize.sh"  | bash -s 4.5.7

RUN gcloud components update
