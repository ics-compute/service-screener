import json, re, os, traceback

import constants as _C
from utils.Config import Config
from utils.Tools import _warn, _info
from frameworks.Framework import Framework
from frameworks.helper.WATools import WATools

class WAFS(Framework):
    WATools = None
    ResultCache = {}
    isBeta = False
    def __init__(self, data):
        super().__init__(data)
        self.isBeta = Config.get('beta', False)

        # Filename of the latest Well-Architected Framework Review report PDF
        # written by ``_hookPostBuildContentDetail``. Lives on the framework
        # instance (rather than global Config) so the WAFSPageBuilder can read
        # it directly without temporal coupling and so cross-account runs each
        # carry their own value.
        self.reportFilename = None

        self.WATools = None
        waTools = WATools('security')
        cliParams = Config.get('_SS_PARAMS')

        tmpParams = None
        self.ResultCache = {}
        if 'others' in cliParams and not cliParams['others'] == None:
            params = cliParams['others']
            cfg = json.loads(params)

            if 'WA' in cfg:
                tmpParams = cfg['WA']

        if tmpParams is not None and waTools.preCheck(tmpParams):
            self.WATools = waTools
            self.WATools.init(tmpParams)
            self.WATools.createReportIfNotExists()
            from frameworks.WAFS.guidance import MAP_PATH
            catalog = json.loads(MAP_PATH.read_text(encoding='utf-8'))
            self.WATools.listAnswers(catalog['practiceTitleDigests'])
            # print(self.WATools.answerSets)


    def formatCheckAndLinks(self, packedData):
        # The framework receives failures only. An empty lookup could mean
        # passed, suppressed, skipped, or never scanned.
        findings = [item for item in packedData if 'r' in item]
        if findings:
            return super().formatCheckAndLinks(findings)
        return ['No reported finding for these checks. Manual review required.', '', 0]

    def _hookPostItemActivity(self, title, section, checks, comp):
        if self.WATools and self.WATools.HASPERMISSION:
            match = self.WATools.answerSets.get(f'{title}-{section}')
            if match:
                question, choice, choice_title = match
                if comp == -1:
                    self.ResultCache.setdefault(question, {})[choice] = choice_title
        return title, section, checks, comp

    def _hookPostItemsLoop(self):
        if not self.WATools or not self.WATools.HASPERMISSION:
            return
        for question, failed in self.ResultCache.items():
            selected = self.WATools.selectedChoices[question].difference(failed)
            notes = 'Service Screener findings affect these practices:\n' + '\n'.join(failed.values())
            self.WATools.updateAnswers(question, sorted(selected), notes)

    def _hookPostBuildContentDetail(self):
        if self.WATools is None or self.WATools.HASPERMISSION is False:
            return

        self.WATools.createMilestoneIfNotExists()

        # Generate Well-Architected Framework Review Report (PDF) and save it
        # 1) Inside the WAFS account folder so the WAFS.html download button works
        # 2) Inside usecases/wa-summarizer/wafr_report for downstream summarizer tooling
        try:
            acctFolder = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
            wafrLocalDir = os.path.join(_C.ROOT_DIR, 'usecases', 'wa-summarizer', 'wafr_report')

            output_dirs = []
            if acctFolder:
                output_dirs.append(acctFolder)
            output_dirs.append(wafrLocalDir)

            written = self.WATools.generateReviewReport(output_dirs=output_dirs)
            if written:
                # Expose the filename via the framework instance so WAFSPageBuilder
                # can pick it up explicitly through ``self.framework.reportFilename``
                # rather than via global Config.
                self.reportFilename = self.WATools.waInfo.get('LatestReportFilename')
        except (OSError, IOError) as e:
            # Filesystem failures while writing the PDF copies — surface details
            # so operators can fix permissions/disk-space issues.
            _warn(f"[WAFS]: Filesystem error while saving review report: {str(e)}")
            _warn(traceback.format_exc())
        except Exception as e:
            # Anything else is unexpected. Don't fail the whole framework run,
            # but log a full traceback so the failure is diagnosable instead of
            # being silently dropped.
            _warn(f"[WAFS]: Unable to generate review report: {str(e)}")
            _warn(traceback.format_exc())
