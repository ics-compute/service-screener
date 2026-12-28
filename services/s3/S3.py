import botocore
import json
import time

from utils.Config import Config
from utils.Tools import _pr, _warn
from services.Service import Service
from botocore.config import Config as bConfig

# import drivers here
from services.s3.drivers.S3Bucket import S3Bucket
from services.s3.drivers.S3Control import S3Control
from services.s3.drivers.S3Macie import S3Macie

from utils.Tools import _pi

class S3(Service):
    def __init__(self, region):
        super().__init__(region)
        self.region = region
        # conf = bConfig(region_name=region)
        # print(self.bConfig)
        
        ssBoto = self.ssBoto
        self.s3Client = ssBoto.client('s3', config=self.bConfig)
        self.s3Control = ssBoto.client('s3control', config=self.bConfig)
        self.macieV2Client = ssBoto.client('macie2', config=self.bConfig)
        
    def getResources(self):
        account = Config.get('stsInfo')['Account']
        cache_key = f's3::buckets::{account}'
        buckets = Config.get(cache_key, None)
        if buckets is None:
            buckets = {}
            if self.s3Client.can_paginate('list_buckets'):
                pages = self.s3Client.get_paginator('list_buckets').paginate(
                    PaginationConfig={'PageSize': 10000})
            else:
                # Older supported botocore models predate ListBuckets pagination.
                pages = [self.s3Client.list_buckets()]
            for page in pages:
                for bucket in page['Buckets']:
                    name = bucket['Name']
                    region = bucket.get('BucketRegion')
                    if not region:
                        try:
                            location = self.s3Client.get_bucket_location(Bucket=name)
                        except botocore.exceptions.ClientError as exc:
                            _warn(f"Skipping {name}: unable to determine its Region ({exc})")
                            continue
                        region = location['LocationConstraint'] or 'us-east-1'
                        if region == 'EU':
                            region = 'eu-west-1'
                    Config.set(f's3::bucket_region::{name}', region)
                    buckets.setdefault(region, []).append(bucket)
            Config.set(cache_key, buckets)

        _buckets = buckets.get(self.region, [])
        if not self.tags:
            return _buckets
        
        filteredBuckets = []
        for bucket in _buckets:
            try:
                result = self.s3Client.get_bucket_tagging(Bucket = bucket['Name'])
                tags =result.get('TagSet')
                if self.resourceHasTags(tags):
                    filteredBuckets.append(bucket)
            except botocore.exceptions.ClientError as e:
                if e.response['Error']['Code'] != 'NoSuchTagSet':
                    emsg = e.response['Error']
                    _warn("S3 Error:({}, {}) is not being handled by S3::Service, please submit an issue to github.".format(emsg['Code'], emsg['Message']))
        
        return filteredBuckets    
    
    def advise(self):
        objs = {}
        accountScanned = Config.get('S3_HasAccountScanned', False)
        if accountScanned == False:
            _pi('S3Account')
            obj = S3Control(self.s3Control)
            obj.run(self.__class__)
            objs["Account::Control"] = obj.getInfo()
            
            Config.set('S3_HasAccountScanned', True)
            del obj
        
        buckets = self.getResources()
        
        # Sequential processing (tool already uses multiprocessing at service level)
        for bucket in buckets:
            _pi('S3Bucket', bucket['Name'])
            obj = S3Bucket(bucket['Name'], self.s3Client)
            obj.run(self.__class__)
            
            objs["Bucket::" + bucket['Name']] = obj.getInfo()
            del obj
        
        _pi('S3Macie')
        obj = S3Macie(self.macieV2Client)
        obj.run(self.__class__)
        objs["Macie"] = obj.getInfo()
        return objs

        
if __name__ == "__main__":
    Config.init()
    o = S3('ap-southeast-1')
    o.advise()