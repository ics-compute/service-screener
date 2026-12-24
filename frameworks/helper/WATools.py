import boto3, json, botocore, base64, os
from botocore.exceptions import BotoCoreError
from botocore.config import Config as bConfig
from utils.Config import Config
from datetime import datetime
from utils.Tools import _warn, _info
import time

## --others '{"WA": {"region": "ap-southeast-1", "reportName":"SS_Report", "newMileStone":0}}'

class WATools():
    DEFAULT_REPORTNAME = 'SS_Report'
    DEFAULT_NEWMILESTONE = 0
    waInfo = {
        'isExists': False,
        'WorkloadId': None,
        'LensesAlias': 'wellarchitected'
    }

    HASPERMISSION = True

    def __init__(self, pillarId):
        self.pillarId = pillarId
        self.waInfo = {
            'isExists': False,
            'WorkloadId': None,
            'LensesAlias': 'wellarchitected'
        }

        pass

    def preCheck(self, params):
        if not 'reportName' in params:
            params['reportName'] = self.DEFAULT_REPORTNAME

        if not 'newMileStone' in params:
            params['newMileStone'] = 0

        if not 'region' in params:
            params['region'] = Config.get('REGIONS_SELECTED')[0]

        print("*** [WATool] Checking existing Well-Architected data in region: {}".format(params['region']))
        self.region = params['region']

        return True

    def init(self, cfg):
        self.cfg = cfg
        self.stsInfo = Config.get('stsInfo')

        boto3Config = bConfig(region_name = cfg['region'])
        ssBoto = Config.get('ssBoto', None)

        self.waClient = ssBoto.client('wellarchitected', config=boto3Config)


    def checkIfReportExists(self):
        workload_name = self.cfg['reportName']
        try:
            # List workloads with the given name prefix
            response = self.waClient.list_workloads(
                WorkloadNamePrefix=workload_name,
                MaxResults=50  # Adjust this value as needed
            )

            # Check if any workload matches the exact name
            for workload in response.get('WorkloadSummaries', []):
                if workload['WorkloadName'] == workload_name:
                    self.waInfo['isExists'] = True
                    self.waInfo['WorkloadId'] = workload['WorkloadId']

        except Exception as e:
            _warn(f"Error checking if workload exists: {str(e)}")
            self.HASPERMISSION = False
            return False, None

    def createReportIfNotExists(self):
        """Find an existing Well-Architected workload without creating one."""
        self.checkIfReportExists()
        if self.HASPERMISSION is False:
            return False
        if not self.waInfo['isExists']:
            _info("[WATools] No existing Well-Architected workload found; skipping integration (read-only mode)")
            return False
        return True

    def _get_latest_milestone(self):
        """Helper method to get the latest milestone for a workload"""
        all_milestones = []
        next_token = None

        while True:
            params = {
                'WorkloadId': self.waInfo['WorkloadId'],
                'MaxResults': 20
            }
            if next_token:
                params['NextToken'] = next_token

            response = self.waClient.list_milestones(**params)
            all_milestones.extend(response['MilestoneSummaries'])

            next_token = response.get('NextToken')
            if not next_token:
                break  # No more pages, exit the loop

        if not all_milestones:
            return False

        # Sort milestones by date (most recent first)
        sorted_milestones = sorted(
            all_milestones,
            key=lambda x: x['RecordedAt'],
            reverse=True
        )

        # Get the latest milestone
        latest_milestone = sorted_milestones[0]
        self.waInfo['MilestoneName'] = latest_milestone['MilestoneName']
        self.waInfo['MilestoneNumber'] = latest_milestone['MilestoneNumber']
        return True

    def createMilestoneIfNotExists(self):
        """Select the latest existing milestone; never create one."""
        try:
            if not self._get_latest_milestone():
                _info("[WATools] No existing milestone found; skipping milestone-dependent report")
                return False
            return True
        except BotoCoreError as e:
            _warn(f"[WATools] Unable to list milestones: {e}")
            return False

    def generateReviewReport(self, output_dirs=None, lensAlias=None):
        """Generate a Well-Architected Framework Review report (PDF) for the workload
        and save it to the provided output directories.

        Args:
            output_dirs (list[str]): list of absolute directory paths to save the PDF to.
            lensAlias (str): lens alias/ARN. Defaults to the lens used by this workload.

        Returns:
            list[str]: list of absolute file paths that were written. Empty list on failure.
        """
        if self.HASPERMISSION is False:
            _warn("[WATools] No permission to generate WA Review report, skipped")
            return []

        if not self.waInfo.get('WorkloadId'):
            _warn("[WATools] No WorkloadId available, skip generating WA Review report")
            return []

        if not lensAlias:
            lensAlias = self.waInfo.get('LensesAlias', 'wellarchitected')

        if output_dirs is None:
            output_dirs = []

        # Build report file name with workload + timestamp + milestone (if any)
        cdate = datetime.now().strftime('%Y%m%d-%H%M%S')
        workload_name = self.cfg.get('reportName', self.DEFAULT_REPORTNAME)
        milestoneNumber = self.waInfo.get('MilestoneNumber')

        try:
            apiArgs = {
                'WorkloadId': self.waInfo['WorkloadId'],
                'LensAlias': lensAlias
            }
            if milestoneNumber:
                apiArgs['MilestoneNumber'] = milestoneNumber

            _info(f"[WATools] Generating WA Review report (workload={workload_name}, lens={lensAlias})")
            resp = self.waClient.get_lens_review_report(**apiArgs)
        except botocore.exceptions.ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code in ('AccessDeniedException', 'AccessDenied'):
                _warn(f"[WATools] Access denied when calling GetLensReviewReport: {str(e)}")
                self.HASPERMISSION = False
            else:
                _warn(f"[WATools] Failed to get lens review report: {str(e)}")
            return []
        except Exception as e:
            _warn(f"[WATools] Unexpected error generating review report: {str(e)}")
            return []

        report = resp.get('LensReviewReport', {})
        b64 = report.get('Base64String')
        if not b64:
            _warn("[WATools] GetLensReviewReport returned no Base64String content")
            return []

        try:
            pdfBytes = base64.b64decode(b64)
        except Exception as e:
            _warn(f"[WATools] Failed to decode review report base64 content: {str(e)}")
            return []

        # Build sanitized filename
        safe_name = ''.join(c if c.isalnum() or c in ('-', '_') else '_' for c in workload_name)
        ms_part = f"-m{milestoneNumber}" if milestoneNumber else ""
        filename = f"WAFR_{safe_name}{ms_part}_{cdate}.pdf"

        written = []
        for d in output_dirs:
            try:
                if not d:
                    continue
                os.makedirs(d, exist_ok=True)
                full = os.path.join(d, filename)
                with open(full, 'wb') as f:
                    f.write(pdfBytes)
                written.append(full)
                _info(f"[WATools] WA Review report saved: {full}")
            except Exception as e:
                _warn(f"[WATools] Failed to save WA Review report to {d}: {str(e)}")

        # Expose the latest filename so the page builder can render a download link
        self.waInfo['LatestReportFilename'] = filename
        self.waInfo['LatestReportPaths'] = written
        return written

    def createMilestone(self):
        """Compatibility shim: milestones are never created in read-only mode."""
        _warn("[WATools] Milestone creation is disabled in read-only mode")
        return False

    def listAnswers(self):
        if self.HASPERMISSION is False or not self.waInfo.get('WorkloadId'):
            return None

        next_token = None
        ansArgs = {
            'WorkloadId': self.waInfo['WorkloadId'],
            'LensAlias': self.waInfo['LensesAlias'],
            'PillarId': self.pillarId,
            # 'MilestoneNumber': self.waInfo['MilestoneNumber'],
            'MaxResults': 50
        }

        isSuccess = False
        maxRetry = 3
        currAttempt = 0
        while True:
            currAttempt = currAttempt + 1
            try:
                resp = self.waClient.list_answers(**ansArgs)
                isSuccess = True
                break
            except botocore.errorfactory.ResourceNotFoundException:
                # wait for 3 seconds before retrying
                print("*** [WATools] ListAnswer failed, waiting workload to be generated, retry in 3 seconds")
                if currAttempt >= maxRetry:
                    break
                time.sleep(3)

        if isSuccess == False:
            print("*** [WATools] Unable to retrieve list of checklists, skipped WATool integration")
            return None

        answers = []
        try:
            while True:
                if next_token:
                    ansArgs['nextToken'] = next_token

                resp = self.waClient.list_answers(**ansArgs)
                # print(resp['AnswerSummaries'])
                answers.extend(resp['AnswerSummaries'])

                next_token = resp.get('NextTOken')
                if not next_token:
                    break
        except BotoCoreError as e:
            _warn(f"[ERROR - WATOOLS]: {str(e)}")
            self.HASPERMISSION = False
            return None

        i = 1
        j = 1
        answerSets = {}
        for ans in answers:
            j = 1
            answerSets[f'{i:02}'] = [ans['QuestionId'], ans['QuestionTitle']]
            # print(ans['QuestionId'])
            for choice in ans['Choices']:
                # print(choice)
                fkey = f'{i:02}::{j:02}'
                answerSets[fkey] = [choice['ChoiceId'], choice['Title']]
                j = j+1

            i = i+1

        self.answerSets = answerSets

    def updateAnswers(self, questionId, selectedChoices, unselectedNotes):
        if self.HASPERMISSION == False:
            return None

        # Skip if questionId is None or empty
        if questionId is None or questionId == '':
            _warn(f"[WATOOLS]: Skipping update for invalid questionId: {questionId}")
            return None

        # Validate and clean selectedChoices
        if not selectedChoices:
            selectedChoices = []
        elif isinstance(selectedChoices, str):
            # If it's a string, convert to list
            selectedChoices = [selectedChoices] if selectedChoices.strip() else []
        elif isinstance(selectedChoices, list):
            # Filter out None and empty values, then remove duplicates
            original_count = len(selectedChoices)
            selectedChoices = [choice for choice in selectedChoices if choice is not None and choice != '']
            # Remove duplicates while preserving order
            selectedChoices = list(dict.fromkeys(selectedChoices))

            # Log if duplicates were found
            if len(selectedChoices) != original_count:
                _warn(f"[WATOOLS]: Removed duplicates/empty values for question {questionId}: {original_count} -> {len(selectedChoices)}")
        else:
            _warn(f"[WATOOLS]: Invalid selectedChoices type: {type(selectedChoices)}, converting to empty list")
            selectedChoices = []

        # Validate and clean unselectedNotes
        if unselectedNotes is None:
            unselectedNotes = ""
        elif not isinstance(unselectedNotes, str):
            unselectedNotes = str(unselectedNotes)

        # Truncate notes if too long (AWS limit is typically 2048 characters)
        if len(unselectedNotes) > 2000:
            unselectedNotes = unselectedNotes[:1997] + "..."
            _warn(f"[WATOOLS]: Truncated notes for question {questionId} (too long)")

        ansArgs = {
            'WorkloadId': self.waInfo['WorkloadId'],
            'LensAlias': self.waInfo['LensesAlias'],
            'QuestionId': questionId,
            'SelectedChoices': selectedChoices,
            'Notes': unselectedNotes
        }

        try:
            # Additional validation before API call
            if not self.waInfo.get('WorkloadId'):
                _warn(f"[WATOOLS]: No WorkloadId available, skipping update for question {questionId}")
                return None

            if not self.waInfo.get('LensesAlias'):
                _warn(f"[WATOOLS]: No LensAlias available, skipping update for question {questionId}")
                return None

            return None

        except Exception as e:
            error_msg = str(e)
            if 'ValidationException' in error_msg:
                _warn(f"[ERROR - WATOOLS]: Validation failed for question {questionId}")
                _warn(f"[ERROR - WATOOLS]: QuestionId: {questionId}")
                _warn(f"[ERROR - WATOOLS]: SelectedChoices: {selectedChoices}")
                _warn(f"[ERROR - WATOOLS]: Notes length: {len(unselectedNotes)}")
                _warn(f"[ERROR - WATOOLS]: Validation error: {error_msg}")
            else:
                _warn(f"[ERROR - WATOOLS]: {error_msg}")

            # Don't disable permissions for validation errors, just skip this update
            if 'ValidationException' not in error_msg:
                self.HASPERMISSION = False
            return None
