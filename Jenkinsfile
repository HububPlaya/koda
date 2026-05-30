// Jenkinsfile — koda code review pipeline
// Add this to your repo root.
// Required Jenkins credentials: ANTHROPIC_API_KEY (Secret text)

pipeline {
    agent {
        docker {
            image 'python:3.12-slim'
            args '--user root'
        }
    }

    environment {
        ANTHROPIC_API_KEY = credentials('ANTHROPIC_API_KEY')
        DEVAI_BACKEND     = 'anthropic'
    }

    options {
        timeout(time: 30, unit: 'MINUTES')
    }

    stages {
        stage('Install koda') {
            steps {
                sh 'pip install koda[anthropic] --quiet'
            }
        }

        stage('Secret Scan') {
            steps {
                script {
                    def status = sh(
                        script: 'koda secrets ./ --output secrets-findings.json',
                        returnStatus: true
                    )
                    if (status != 0) {
                        unstable('Secrets detected in codebase!')
                    }
                }
            }
        }

        stage('Vulnerability Scan') {
            steps {
                sh 'koda vuln ./ --json-out vuln-findings.json || true'
            }
        }

        stage('Code Review') {
            steps {
                script {
                    def reviewArgs = ''
                    if (env.CHANGE_ID) {
                        // Pull request — review changed files only
                        reviewArgs = "--changed-only --since-ref origin/${env.CHANGE_TARGET}"
                        echo "Reviewing changed files in PR #${env.CHANGE_ID}"
                    } else {
                        echo "Reviewing full codebase on ${env.BRANCH_NAME}"
                    }

                    sh """
                        koda review ${reviewArgs} \
                            --sarif koda.sarif \
                            --json-out koda-findings.json \
                            --no-store || true
                    """
                }
            }
        }

        stage('IaC Review') {
            when {
                anyOf {
                    changeset '**/Dockerfile*'
                    changeset '**/*.tf'
                    changeset '**/*.yaml'
                    changeset '**/*.yml'
                }
            }
            steps {
                sh 'koda iac ./ --json-out iac-findings.json || true'
            }
        }

        stage('Report') {
            steps {
                script {
                    def findings = readJSON file: 'koda-findings.json'
                    def allFindings = findings.values().flatten()
                    def nCrit = allFindings.count { it.severity == 'critical' }
                    def nWarn = allFindings.count { it.severity == 'warning' }

                    echo "koda Review: ${nCrit} critical, ${nWarn} warnings"

                    if (nCrit > 0) {
                        unstable("${nCrit} critical findings detected")
                    }
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: '*.sarif,*-findings.json', allowEmptyArchive: true

            // Publish SARIF if the Warnings Next Generation plugin is installed
            recordIssues(
                enabledForFailure: true,
                tools: [sarif(pattern: 'koda.sarif', name: 'koda')]
            )
        }

        failure {
            mail to: env.CHANGE_AUTHOR_EMAIL ?: '',
                 subject: "koda: Critical findings in ${env.JOB_NAME} #${env.BUILD_NUMBER}",
                 body: "koda found critical issues. See ${env.BUILD_URL} for details."
        }
    }
}
