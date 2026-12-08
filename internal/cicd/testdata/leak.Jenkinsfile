pipeline {
  agent any
  environment {
    REGISTRY_TOKEN = credentials('registry-token')
  }
  stages {
    stage('Login') {
      steps {
        sh "echo login ${REGISTRY_TOKEN} build ${BUILD_NUMBER}"
        withCredentials([string(credentialsId: 'deploy-token', variable: 'DEPLOY_TOKEN')]) {
          sh """
            echo deploy $DEPLOY_TOKEN
          """
        }
      }
    }
  }
}
