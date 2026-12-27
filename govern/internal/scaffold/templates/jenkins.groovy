// Decionis govern: one verdict before this stage's command runs, with a
// signed Decision Dossier of it. Written by `govern init`; paste the stage
// into your Jenkinsfile's `stages` and add the credential it names.
//
// It enforces from the first run: the command after `--` runs only on an
// ALLOW whose single-use grant the stage claimed. Add a secret-text
// credential `decionis-api-key` and the workspace id from
// https://decionis.com/quickstart; until they exist the stage fails, because
// enforcement never runs ungoverned. To watch first instead, set GOVERN_MODE
// to 'shadow': the verdict is recorded beside the command, and the stage
// never fails for the gate's sake.
stage('Govern') {
  environment {
    DECIONIS_API_KEY = credentials('decionis-api-key')
    DECIONIS_TENANT_ID = '00000000-0000-0000-0000-000000000000' // the workspace's UUID
    GOVERN_MODE = '{{MODE}}' // {{MODE_NOTE}}
    GOVERN_ACTION = '{{ACTION}}'
    GOVERN_OUTPUT_FILE = 'govern.env'
  }
  steps {
    sh 'curl -fsSL https://raw.githubusercontent.com/decionis/agentsafe/master/govern/install.sh | GOVERN_VERSION={{VERSION}} GOVERN_INSTALL_PREFIX="$WORKSPACE/.govern" sh'
    sh 'PATH="$WORKSPACE/.govern/bin:$PATH" govern run -- true' // replace `true` with the command the verdict gates
  }
}
